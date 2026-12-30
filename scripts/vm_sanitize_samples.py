#!/usr/bin/env python3
"""
vm_sanitize_samples.py — logs/linux_vm/ 의 원본(logread 출력)에서 저장소에 올릴 표본을 만든다(3-4준비).
  python3 scripts/vm_sanitize_samples.py <원본.jsonl> <목록.json> <나갈 폴더>
  목록.json(logs/ 에만 둠): {"names": {"원래 계정·호스트": "바꿀 이름"}, "addrs": {"원래 주소": "바꿀 주소"},
                            "cases": {"파일이름": [["시작 UTC", "끝 UTC"], …]}}
바꾸는 것: 계정·호스트 이름, 주소, boot id·seqnum id·커서(같은 값은 같은 값으로), 키 지문. sudo 의 PWD 경로와 COMMAND 인자는 지운다.
그대로 두는 것: 칸 이름, 줄 순서, 시각, PID, 포트, UID. 바꾼 뒤 원래 값이 하나라도 남으면 파일을 쓰지 않고 실패한다.
"""
import hashlib, json, os, re, sys
from datetime import datetime, timezone


def main(src, spec, out):
    spec = json.load(open(spec)); lines = [json.loads(x) for x in open(src)]
    head, tail, rows = lines[0], lines[-1], lines[1:-1]
    assert tail.get("secdb_logread_end") == 1 and tail["status"] == "ok", "끝줄이 ok 가 아님"
    ids, secret = {}, set()

    def fake(v, kind):
        secret.add(v)
        return ids.setdefault(v, hashlib.sha256(f"{kind}{len(ids)}".encode()).hexdigest()[:32])

    def text(s):
        s = re.sub(r"(COMMAND=\S+)[ ].*", r"\1 [인자 지움]", s, flags=re.S)
        s = re.sub(r"PWD=[^;]*? ;", "PWD=[경로 지움] ;", s)
        s = re.sub(r"SHA256:[A-Za-z0-9+/]{43}", lambda m: (secret.add(m[0][7:]), "SHA256:" + "EXAMPLE" + "0" * 36)[1], s)
        for a, b in spec["addrs"].items():
            s = re.sub(rf"(?<![\d.]){re.escape(a)}(?![\d.])", b, s)
        for a, b in spec["names"].items():
            s = re.sub(rf"(?<![A-Za-z0-9_]){re.escape(a)}(?![A-Za-z0-9_])", b, s)
        return s

    def cursor(c):
        p = dict(x.split("=", 1) for x in c.split(";"))
        p["s"], p["b"] = fake(p["s"], "s"), fake(p["b"], "b")
        secret.add(p["x"]); p["x"] = hashlib.sha256(p["i"].encode()).hexdigest()[:len(p["x"])]
        return ";".join(f"{k}={v}" for k, v in p.items())

    def row(x):
        y = {}
        for k, v in x.items():
            y[k] = (cursor(v) if k == "__CURSOR" else fake(v, "b") if k == "_BOOT_ID" else fake(v, "s") if k == "__SEQNUM_ID"
                    else text(v) if isinstance(v, str) else v)
        return y

    at = lambda s: datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    done = {}
    for name, spans in spec["cases"].items():
        pick = [row(x) for x in rows if any(at(a) <= int(x["__REALTIME_TIMESTAMP"]) / 1e6 < at(b) + 1 for a, b in spans)]
        assert pick, f"{name}: 줄 없음"
        h = {"secdb_logread": 1, "vm_now_usec": int(pick[-1]["__REALTIME_TIMESTAMP"]) + 1000000, "boot_id": pick[-1]["_BOOT_ID"],
             "cursor_found": None, "max_lines": head["max_lines"]}
        body = [json.dumps(p, ensure_ascii=False, separators=(",", ":")) for p in pick]
        t = {**tail, "lines": len(body), "bytes": sum(len(b.encode()) + 1 for b in body)}
        done[name] = "\n".join([json.dumps(h), *body, json.dumps(t)]) + "\n"
    bad = [*spec["names"], *spec["addrs"], *secret]
    for name, t in done.items():
        left = [i for i, b in enumerate(bad) if re.search(rf"(?<![A-Za-z0-9]){re.escape(b)}(?![A-Za-z0-9])", t)]
        if left:
            sys.exit(f"중단: {name} 에 원래 값이 {len(left)}개 남음 — 아무 파일도 쓰지 않음")
    os.makedirs(out, exist_ok=True)
    for name, t in done.items():
        open(os.path.join(out, name + ".jsonl"), "w").write(t); print(name, t.count("\n") - 2, "줄")


if __name__ == "__main__":
    main(*sys.argv[1:4])
