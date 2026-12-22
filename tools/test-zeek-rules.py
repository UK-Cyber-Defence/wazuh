#!/usr/bin/env python3
"""
UK Cyber Defence - regression test for the Zeek sensor rules.

Usage:  python3 tools/test-zeek-rules.py [--update] [SAMPLES]

Run as root on a TEST Wazuh manager that has this ruleset loaded
(tests/manager-test.sh does both). Each line of SAMPLES (default
tests/zeek-samples.jsonl) is a JSON object:

    rule      the rule ID the record must raise ("none" for no rule at
              level 3 or above)
    location  the log file the sensor's agent read it from; the Zeek rules
              dispatch on it
    log       the record, exactly as Zeek wrote it
    log_format  optional: how the agent read the record ("json" unless
              given; "syslog" for a line from the system log)
    repeat    optional: send the record this many times in one session and
              expect the rule from any of them (frequency rules)
    note      what the record is

The records go through the manager's own logtest, so decoding, the location
dispatch, the lists and the rule order are all exercised. A sample fails when
the manager raises a different rule, which is how a new rule that shadows an
existing one, a changed parent or a broken pattern is caught.

--update rewrites SAMPLES keeping only the samples that pass (used when the
samples are regenerated from a sensor test run). Standard library only.
"""
import json
import os
import socket
import struct
import sys
import time

LOGTEST = "/var/ossec/queue/sockets/logtest"


def request(command, parameters):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(30)
    s.connect(LOGTEST)
    msg = json.dumps({"version": 1, "command": command, "parameters": parameters}).encode()
    s.sendall(struct.pack("<I", len(msg)) + msg)
    size = struct.unpack("<I", s.recv(4, socket.MSG_WAITALL))[0]
    data = b""
    while len(data) < size:
        chunk = s.recv(size - len(data))
        if not chunk:
            break
        data += chunk
    s.close()
    reply = json.loads(data)
    if reply.get("error", 0) != 0 and "data" not in reply:
        raise RuntimeError(reply.get("message", "logtest error"))
    return reply.get("data", {})


def wait_ready(seconds=180):
    """After a restart the manager takes a while to load the rules; until
    then the logtest socket refuses connections."""
    deadline = time.time() + seconds
    while True:
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.connect(LOGTEST)
            s.close()
            return
        except OSError:
            if time.time() > deadline:
                raise SystemExit("the manager's logtest socket (%s) is not accepting connections" % LOGTEST)
            time.sleep(3)


def end_session(token):
    if token:
        try:
            request("remove_session", {"token": token})
        except (RuntimeError, OSError, ValueError):
            pass


def run_sample(sample, token=None):
    """The rules (id, level) raised by the sample's record(s), in order, and
    the session they ran in. Without a token the manager starts a session,
    which loads the whole ruleset and takes several seconds."""
    raised = []
    for _ in range(int(sample.get("repeat", 1))):
        parameters = {"event": sample["log"], "log_format": sample.get("log_format", "json"), "location": sample["location"]}
        if token:
            parameters["token"] = token
        data = request("log_processing", parameters)
        token = data.get("token", token)
        rule = data.get("output", {}).get("rule", {})
        raised.append((str(rule.get("id", "none")), int(rule.get("level", 0))))
    return raised, token


def passes(sample, raised):
    if sample["rule"] == "none":
        return all(level < 3 for _, level in raised)
    return any(rid == sample["rule"] for rid, _ in raised)


def main(argv):
    update = "--update" in argv
    args = [a for a in argv if a != "--update"]
    path = args[0] if args else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tests", "zeek-samples.jsonl")
    samples = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip() and not line.startswith("#")]
    wait_ready()
    failed, kept, shared = 0, [], None
    for sample in samples:
        if "repeat" in sample:
            # Counting rules need a session of their own.
            raised, own = run_sample(sample)
            end_session(own)
            ok = passes(sample, raised)
        else:
            # Single records share one session. If an earlier record in it
            # changed the outcome (a counting rule, an ignore time), the
            # record is tried again alone before it is called a failure.
            raised, shared = run_sample(sample, shared)
            ok = passes(sample, raised)
            if not ok:
                raised, own = run_sample(sample)
                end_session(own)
                ok = passes(sample, raised)
        if ok:
            kept.append(sample)
            print("ok   %-7s %s" % (sample["rule"], sample.get("note", "")))
        else:
            failed += 1
            got = ", ".join(sorted({"%s (level %d)" % r for r in raised}))
            print("FAIL %-7s %s: raised %s" % (sample["rule"], sample.get("note", ""), got))
    end_session(shared)
    if update:
        with open(path, "w", encoding="utf-8") as f:
            for sample in kept:
                f.write(json.dumps(sample, sort_keys=True, separators=(",", ":")) + "\n")
        print("%d sample(s) kept, %d dropped" % (len(kept), failed))
        return 0
    print("%d sample record(s) raised the expected rule, %d did not" % (len(samples) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
