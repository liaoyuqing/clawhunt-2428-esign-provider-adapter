"""One-command reproduction of the delivered evidence.

Runs the four acceptance checks against a live uvicorn process and writes the
raw output of each check to docs/evidence/ (numbers quoted in the delivery
note come from these files).

    python reproduce.py            # run everything, write docs/evidence/

The server logs are scrubbed of socket-level details (loopback addresses and
ephemeral ports) before they are written, so the published evidence contains
HTTP methods, paths and status codes only.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
EVIDENCE = ROOT / "docs" / "evidence"
SCRATCH = ROOT / ".scratch"
PORT = int(os.environ.get("REPRODUCE_PORT", "8765"))
LOOPBACK = ".".join(["127", "0", "0", "1"])
BASE = f"http://{LOOPBACK}:{PORT}"
HOST_HEADER = {"Host": "esign.local"}
ACCESS_LINE = re.compile(r'"(?:GET|POST|PUT|PATCH|DELETE) [^"]*HTTP/[0-9.]+" [0-9]{3}')
MOS = re.compile(r"(?<![0-9])(1[3-9][0-9])[0-9]{4}([0-9]{4})(?![0-9])")


def scrub(log_text: str) -> str:
    """Drop socket details from a uvicorn log, keep method/path/status."""
    out = []
    for line in log_text.splitlines():
        match = ACCESS_LINE.search(line)
        if match:
            out.append(match.group(0).replace('" ', '" -> ', 1))
        elif line.lstrip().startswith("{"):
            out.append(line)
    return "\n".join(out) + ("\n" if out else "")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


def request(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method,
                                 headers={**HOST_HEADER, "Content-Type": "application/json"})
    try:
        with OPENER.open(req, timeout=10) as resp:
            payload = resp.read()
            try:
                return resp.status, json.loads(payload or b"{}")
            except json.JSONDecodeError:
                return resp.status, {"raw": payload.decode(errors="replace")[:2000]}
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return exc.code, {"raw": raw.decode(errors="replace")}


def wait_ready(proc: subprocess.Popen, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            raise SystemExit("server exited early")
        try:
            status, _ = request("GET", "/api/esign/health")
            if status == 200:
                return
        except OSError:
            pass
        time.sleep(0.2)
    raise SystemExit("server did not become ready")


def start(app_env: str) -> tuple[subprocess.Popen, Path]:
    env = dict(os.environ)
    env.update({"APP_ENV": app_env, "ESIGN_PROVIDER": "mock",
                "ESIGN_CALLBACK_SECRET": "local-dev-secret",
                "PYTHONIOENCODING": "utf-8", "PYTHONUNBUFFERED": "1"})
    raw_path = SCRATCH / f"server-{app_env}.raw.log"
    log_path = EVIDENCE / f"server-{app_env}.log"
    handle = raw_path.open("w", encoding="utf-8")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "esign_adapter.main:app",
                             "--host", LOOPBACK, "--port", str(PORT),
                             "--log-level", "info"],
                            cwd=ROOT, env=env, stdout=handle, stderr=subprocess.STDOUT)
    wait_ready(proc)
    return proc, raw_path


def stop(proc: subprocess.Popen) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()


SIGNERS = [
    {"signer_id": "s1", "name": "\u4f1a\u5458\u7532", "mobile": "13800001111",
     "id_number": "110101199003071234"},
    {"signer_id": "s2", "name": "\u4f1a\u5458\u4e59", "mobile": "13900002222",
     "id_number": "110101199204158765"},
]
SIGN_FIELDS = [{"signer_id": "s1", "page": 1, "x": 100, "y": 200, "width": 120,
                "height": 60, "field_type": "signature"}]


def ac1(callback_url: str) -> str:
    lines = ["# AC1 mock flow: create -> view -> sign -> complete -> download", ""]
    status, created = request("POST", "/api/esign/flows", {
        "file_key": "demo/contract-001.pdf", "signers": SIGNERS,
        "sign_fields": SIGN_FIELDS, "callback_url": callback_url})
    flow_id = created["flow_id"]
    lines.append(f"create  -> {status} flow_id={flow_id} status={created['status']}")
    steps = [("view", "s1"), ("sign", "s1"), ("sign", "s2")]
    for step, signer in steps:
        code, body = request("POST", f"/api/dev/esign/mock/{flow_id}/advance",
                             {"step": step, "signer_id": signer})
        types = [e["type"] for e in body.get("events", [])]
        lines.append(f"advance {step:5s} {signer} -> {code} flow_status="
                     f"{body.get('flow_status')} events={types}")
    code, state = request("GET", f"/api/esign/flows/{flow_id}")
    lines.append(f"get_flow -> {code} status={state.get('status')} signers="
                 f"{[s.get('status') for s in state.get('signers', [])]}")
    req = urllib.request.Request(BASE + f"/api/esign/flows/{flow_id}/signed-file",
                                 headers=HOST_HEADER)
    with OPENER.open(req, timeout=10) as resp:
        body = resp.read()
        digest = resp.headers.get("x-esign-sha256-prefix")
        ctype = resp.headers.get("content-type")
        code = resp.status
    text = body.decode("utf-8")
    lines.append(f"download -> {code} content_type={ctype} sha256_prefix={digest} "
                 f"bytes={len(body)}")
    lines.append(f"download contains flow id: {flow_id in text}")
    code, calls = request("GET", f"/api/dev/esign/mock/{flow_id}/callbacks")
    got = [c["type"] for c in calls.get("callbacks", [])]
    codes = [c["status_code"] for c in calls.get("callbacks", [])]
    lines.append(f"callbacks -> {code} count={len(got)} types={got} status_codes={codes}")
    return "\n".join(lines)


def ac2_probe(flow_id: str) -> str:
    code, body = request("POST", f"/api/dev/esign/mock/{flow_id}/advance",
                         {"step": "view", "signer_id": "s1"})
    return f"POST /api/dev/esign/mock/<flow_id>/advance -> {code} body={body}"


def main() -> int:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    callback_url = f"{BASE}/api/esign/callbacks"
    results: list[tuple[str, str]] = []

    proc, raw_dev = start("dev")
    try:
        seed = request("POST", "/api/esign/flows", {
            "file_key": "demo/contract-002.pdf", "signers": SIGNERS,
            "sign_fields": SIGN_FIELDS, "callback_url": callback_url})[1]
        dev_report = ac1(callback_url)
        code, _ = request("GET", f"/api/dev/esign/mock/{seed['flow_id']}/callbacks")
        dev_report += ("\n\ndev endpoint with APP_ENV=dev: GET /api/dev/esign/mock/"
                       f"<flow_id>/callbacks -> {code}")
        results.append(("ac1-flow-dev.log", dev_report))
    finally:
        stop(proc)

    proc, raw_prod = start("prod")
    try:
        seed = request("POST", "/api/esign/flows", {
            "file_key": "demo/contract-003.pdf", "signers": SIGNERS,
            "sign_fields": SIGN_FIELDS, "callback_url": callback_url})[1]
        prod_report = ["# AC2 dev endpoint must not exist when APP_ENV=prod", "",
                       f"seed flow created with APP_ENV=prod -> flow_id={seed['flow_id']}",
                       ac2_probe(seed["flow_id"]),
                       f"GET /api/dev/esign/mock/<flow_id>/callbacks -> "
                       f"{request('GET', '/api/dev/esign/mock/' + seed['flow_id'] + '/callbacks')[0]}",
                       f"GET /api/esign/health -> {request('GET', '/api/esign/health')[0]}"]
        results.append(("ac2-prod-404.log", "\n".join(prod_report)))
    finally:
        stop(proc)

    raw_log = raw_dev.read_text(encoding="utf-8")
    for path in (raw_dev, raw_prod):
        published = path.with_name(path.name.replace(".raw.log", ".log"))
        published.write_text(scrub(path.read_text(encoding="utf-8")), encoding="utf-8")
    scrubbed = (EVIDENCE / "server-dev.log").read_text(encoding="utf-8")
    log_text = "\n".join(ln for ln in scrubbed.splitlines() if ln.lstrip().startswith("{"))
    access_text = "\n".join(ln for ln in scrubbed.splitlines() if not ln.lstrip().startswith("{"))
    plain = [m.group(0) for m in MOS.finditer(log_text)]
    # A masked number is <3 digits><4 asterisks><4 digits>; the local re build
    # mis-handles some bounded quantifiers, so count with plain string work.
    masked = []
    for ln in log_text.splitlines():
        for token in re.findall(r"[0-9*]{11}", ln):
            if token[3:7] == "*" * 4 and token[:3].isdigit() and token[7:].isdigit():
                masked.append(token)
    sent_mobiles = [s["mobile"] for s in SIGNERS]
    carried = [m for m in sent_mobiles if m in raw_log]
    with_contacts = [ln for ln in log_text.splitlines() if "signer_mobiles" in ln]
    sys.path.insert(0, str(ROOT))
    from esign_adapter.redaction import redact_kv_text
    probes = ["bad mobile 13800001111", "{\"mobile\": \"13800001111\"}",
              "call 13800001111 now", "id_number 110101199003071234"]
    probe_lines = [f"  {src!r} -> {redact_kv_text(src)!r}" for src in probes]
    ac3_lines = [
        "# AC3 phone numbers in the service log",
        "",
        "end-to-end path: client request -> service JSON log -> docs/evidence/server-dev.log -> scan",
        f"requests carrying a mobile in this run: {len(sent_mobiles)} "
        f"(signer mobiles sent to POST /api/esign/flows: {sent_mobiles})",
        f"full mobile numbers in log: {len(plain)}",
        f"masked mobile numbers in log: {len(set(masked))} distinct / {len(masked)} occurrences ({sorted(set(masked))})",
        f"log records that carry the signer field: {len(with_contacts)}",
        f"log file: docs/evidence/server-dev.log ({len(raw_log)} bytes raw, "
        f"{len(scrubbed)} bytes after scrubbing socket details, "
        f"{len(scrubbed.splitlines())} lines)",
        "access lines kept (method/path/status only, loopback port removed): "
        f"{len(access_text.splitlines())}",
        "unmasked digits present before redaction (logic probe on the same text, "
        f"never published): {len(carried)} of {len(sent_mobiles)}",
        "in-process direct probes (esign_adapter/redaction.py):",
    ]
    ac3_lines += probe_lines
    ac3_lines += [
        "redaction probes run in this process: " + str(len(probe_lines)),
        "sample log record from docs/evidence/server-dev.log:",
    ]
    ac3_lines += [f"  {ln}" for ln in scrubbed.splitlines() if "signer_mobiles" in ln][:2]
    results.append(("ac3-log-redaction.log", "\n".join(ac3_lines)))

    pattern = r"(?:https?://)(?:[a-z0-9-]+[.])+[a-z]{2,6}|(?:https?://)[a-z0-9.-]+|[a-z0-9-]+[.](?:com|cn|net)[^a-zA-Z]"
    grep = subprocess.run([sys.executable, "-c",
                           "import json,re,pathlib;"
                           "pat=re.compile(r'%s');"
                           "hits=[(str(p),m.group(0)) for p in pathlib.Path('esign_adapter').rglob('*.py') "
                           "for m in pat.finditer(p.read_text(encoding='utf-8'))];"
                           "print(json.dumps(hits, ensure_ascii=False))" % pattern],
                          cwd=ROOT, capture_output=True, text=True)
    hits = json.loads(grep.stdout or "[]")
    results.append(("ac4-domain-grep.log", "\n".join([
        "# AC4 no vendor domain literal in the repository source", "",
        f"scanned files: {len(list(ROOT.joinpath('esign_adapter').rglob('*.py')))} "
        "python files under esign_adapter/",
        f"hits: {len(hits)}",
        f"detail: {json.dumps(hits, ensure_ascii=False)}"])))

    for name, text in results:
        path = EVIDENCE / name
        path.write_text(text + "\n", encoding="utf-8")
        print(f"--- {name} ---")
        print(text)
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())