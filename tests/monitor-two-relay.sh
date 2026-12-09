#!/bin/sh
#
# monitor-two-relay.sh - compare two ptp4l builds as an 802.1AS relay
#
# Runs a grandmaster, a three-port relay and a slave on veth pairs in an
# unprivileged network namespace (unshare -rn, no root needed), once with
# each build, captures what the relay transmits on its downstream port
# and prints a normalized comparison. The relay runs Monitor Two's
# configuration, meta-xebros recipes-avb-bridge/linuxptp/linuxptp/gPTP.cfg,
# verbatim except for interface names, UDS paths, a neighborPropDelayThresh
# large enough for software timestamps, and no phc_index (software
# timestamping has no PHC).
#
# Usage:
#   tests/monitor-two-relay.sh [options] BEFORE AFTER
#
#   BEFORE, AFTER  a built linuxptp tree, or a ptp4l binary
#   -p PMC         the pmc to query with (default: the one beside the AFTER
#                  ptp4l); it must be able to send GET PATH_TRACE_LIST
#   -t SECONDS     run time per build and scenario (default 40)
#   -s SCENARIO    run only this scenario (repeatable; default: all):
#                    path-trace         the grandmaster sends a path trace
#                                       TLV, as 802.1AS grandmasters do
#                    no-path-trace      the grandmaster sends none
#                    relay-grandmaster  no grandmaster: the relay is
#                                       grandmaster and sends its own
#                                       Announce and Sync
#                    looped-path        a better master's Announces already
#                                       hold the relay in their path trace
#   -x SCENARIO    a difference in SCENARIO is expected: print it, but do
#                  not fail on it (repeatable)
#   -o BOUND_NS    bound on the slave's median |master offset| (default 100000)
#   -k             keep the work directory (pcaps, logs, configs)
#
# Compared, between the two builds: every distinct message the relay sends
# on its downstream port (Announce flags, grandmaster identity and quality,
# stepsRemoved and all TLVs including the path trace; Sync; Follow_Up with
# follow_up_info, its rate offset masked; Pdelay; Signaling), the interval
# of each message type, the final port states of all three clocks, and
# whether the slave synchronised through the relay (median |master offset|
# within the bound). Shown but not compared, since 2 s polling catches
# transients by chance: the port states over time. The relay's GET
# PATH_TRACE_LIST is checked against the path trace it forwards for its
# grandmaster ("n/a" for a ptp4l that does not answer it); a mismatch fails
# only if the AFTER build newly has it. A relay forwarding Announces whose
# path trace already holds it is reported as a KNOWN ISSUE, not a failure.
# Children are stopped on any exit or signal. Exit status: 0 when nothing
# differed unexpectedly, 1 otherwise (or if pmc cannot send GET
# PATH_TRACE_LIST), 2 on a usage or setup error.
#
# Example, a change against its parent:
#   git worktree add /tmp/before HEAD~1 && make -C /tmp/before
#   make && tests/monitor-two-relay.sh /tmp/before .

if [ -z "$MT2_IN_NETNS" ]; then
	if ! unshare -rn true 2>/dev/null; then
		echo "monitor-two-relay: unshare -rn is not permitted here" >&2
		exit 2
	fi
	MT2_IN_NETNS=1 exec unshare -rn "$0" "$@"
fi

exec python3 -I - "$@" <<'PYTHON'
import getopt, math, os, re, shutil, signal, socket, statistics, struct, subprocess, sys
import tempfile, threading, time

# Monitor Two's gPTP.cfg (meta-xebros recipes-avb-bridge/linuxptp/linuxptp).
# Only the port sections, the UDS paths and neighborPropDelayThresh differ,
# and phc_index 1 is left out: with -S there is no PHC to name.
RELAY_CFG = """
[global]
assume_two_step		1
clock_type		RELAY
delay_mechanism		P2P
fault_reset_interval	ASAP
follow_up_info		1
free_running		1
freq_est_interval	3
min_neighbor_prop_delay	-20000000
network_transport	L2
path_trace_enabled	1
priority1		248
priority2		248
ptp_dst_mac		01:80:C2:00:00:0E
ptp_minor_version	0
sanity_freq_limit	0
step_threshold		1
tc_spanning_tree	1
tx_timestamp_timeout	1000

allowedLostResponses	9
announceReceiptTimeout	10
gmCapable		1
logAnnounceInterval	0
logSyncInterval		-3
neighborPropDelayThresh	{thresh}
syncReceiptTimeout	3
transportSpecific	1
uds_address		{work}/relay
uds_ro_address		{work}/relay-ro

[r0]

[r1]

[r2]
"""

# Grandmaster and slave: configs/gPTP.cfg settings. free_running, since a
# user namespace may not adjust CLOCK_REALTIME; all three share that clock.
END_CFG = """
[global]
gmCapable		1
priority1		{priority1}
priority2		248
logAnnounceInterval	0
logSyncInterval		-3
syncReceiptTimeout	3
neighborPropDelayThresh	{thresh}
min_neighbor_prop_delay	-20000000
assume_two_step		1
path_trace_enabled	{path_trace}
follow_up_info		1
transportSpecific	0x1
ptp_dst_mac		01:80:C2:00:00:0E
network_transport	L2
delay_mechanism		P2P
free_running		1
slaveOnly		{slave_only}
uds_address		{work}/{name}
uds_ro_address		{work}/{name}-ro
"""

THRESH = 10000000
# veth pairs with fixed MAC addresses, so clock identities match across runs
LINKS = [("g0", "02:00:00:00:00:01", "r0", "02:00:00:00:01:00"),
         ("s0", "02:00:00:00:02:00", "r1", "02:00:00:00:01:01"),
         ("x0", "02:00:00:00:03:00", "r2", "02:00:00:00:01:02")]
# Scenario: the grandmaster's path_trace_enabled (None: no grandmaster), and
# whether to inject Announces whose path trace already holds the relay.
SCENARIOS = {"path-trace": (1, False), "no-path-trace": (0, False),
             "relay-grandmaster": (None, False), "looped-path": (1, True)}
RELAY_ID = "020000.fffe.000100"
LOOP_GM = "0f0f0f.fffe.0f0f0f"
CHILDREN = []
MSG = {0x0: "Sync", 0x2: "Pdelay_Req", 0x3: "Pdelay_Resp", 0x8: "Follow_Up",
       0xa: "Pdelay_Resp_Follow_Up", 0xb: "Announce", 0xc: "Signaling", 0xd: "Management"}


def usage(msg):
    print(f"monitor-two-relay: {msg}", file=sys.stderr)
    sys.exit(2)


def resolve(build):
    if os.path.isdir(build):
        ptp4l = os.path.join(build, "ptp4l")
    else:
        ptp4l = build
    ptp4l = os.path.abspath(ptp4l)
    if not os.access(ptp4l, os.X_OK):
        usage(f"no ptp4l at {ptp4l}")
    return ptp4l


def spawn(args, **kw):
    """Start a child that cleanup() stops, whatever ends the run."""
    child = subprocess.Popen(args, **kw)
    CHILDREN.append(child)
    return child


def stop(child):
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
    if child in CHILDREN:
        CHILDREN.remove(child)


def cleanup(*_):
    for child in list(CHILDREN):
        stop(child)


def on_signal(signum, _):
    cleanup()
    sys.exit(128 + signum)


def sh(*args):
    subprocess.run(args, check=True)


def setup_links():
    for a, amac, b, bmac in LINKS:
        sh("ip", "link", "add", a, "type", "veth", "peer", "name", b)
        sh("ip", "link", "set", a, "address", amac)
        sh("ip", "link", "set", b, "address", bmac)
        sh("ip", "link", "set", a, "up")
        sh("ip", "link", "set", b, "up")


def cidstr(b):
    h = b.hex()
    return f"{h[0:6]}.{h[6:10]}.{h[10:16]}"


def pidstr(b):
    return f"{cidstr(b[0:8])}-{struct.unpack('!H', b[8:10])[0]}"


def tlvs(p, off, end):
    out, path = [], None
    while off < end:
        if off + 4 > end:
            out.append(f"MALFORMED(trailing {end - off} octets {p[off:end].hex()})")
            break
        t, l = struct.unpack("!HH", p[off:off + 4])
        v = p[off + 4:off + 4 + l]
        if off + 4 + l > end:
            out.append(f"MALFORMED(type 0x{t:04x} length {l} beyond message: {p[off:end].hex()})")
            break
        if t == 0x0008:
            path = [cidstr(v[i:i + 8]) for i in range(0, l - l % 8, 8)]
            out.append("PATH_TRACE[" + " ".join(path) + "]")
        elif t == 0x0003 and v[0:6] == bytes.fromhex("0080c2000001") and len(v) == 28:
            # follow_up_info: mask cumulativeScaledRateOffset (rate-dependent)
            out.append(f"FOLLOW_UP_INFO(csro=* {v[10:].hex()})")
        else:
            out.append(f"TLV(0x{t:04x} {v.hex()})")
        off += 4 + l
    return out, path


def normalize(p):
    """One message's comparable fields, without times and sequence numbers."""
    mtype = p[0] & 0x0f
    length = struct.unpack("!H", p[2:4])[0]
    name = MSG.get(mtype, f"type{mtype}")
    common = (f"ts={p[0] >> 4} ver=0x{p[1]:02x} len={length} dom={p[4]} "
              f"flags={p[6:8].hex()} src={pidstr(p[20:30])} ctl={p[32]} "
              f"logint={struct.unpack('!b', p[33:34])[0]}")
    end = min(length, len(p))
    path, gm = None, None
    if mtype == 0xb:
        prio1, cls, acc, var, prio2 = struct.unpack("!BBBHB", p[47:53])
        sr, src = struct.unpack("!HB", p[61:64])
        t, path = tlvs(p, 64, end)
        gm = cidstr(p[53:61])
        body = (f"utc={struct.unpack('!h', p[44:46])[0]} prio1={prio1} class={cls} "
                f"acc=0x{acc:02x} var=0x{var:04x} prio2={prio2} gm={cidstr(p[53:61])} "
                f"stepsRemoved={sr} timeSource=0x{src:02x} " + " ".join(t))
    elif mtype in (0x3, 0xa):
        t, _ = tlvs(p, 54, end)
        body = f"req={pidstr(p[44:54])} " + " ".join(t)
    elif mtype == 0xc:
        t, _ = tlvs(p, 44, end)
        body = f"target={pidstr(p[34:44])} " + " ".join(t)
    elif mtype in (0x0, 0x8, 0x2):
        t, _ = tlvs(p, 44 if mtype != 0x2 else 54, end)
        body = " ".join(t)
    else:
        body = ""
    return name, f"{name}: {common} {body}".rstrip(), (gm, path)


def read_pcap(path):
    data = open(path, "rb").read()
    if len(data) < 24:
        return []
    endian = "<" if data[0:4] == b"\xd4\xc3\xb2\xa1" else ">"
    off, frames = 24, []
    while off + 16 <= len(data):
        sec, usec, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        frames.append((sec + usec / 1e6, data[off + 16:off + 16 + incl]))
        off += 16 + incl
    return frames


def pmc(pmc_bin, work, uds, cmd):
    try:
        r = subprocess.run([pmc_bin, "-u", "-b", "0", "-f", f"{work}/pmc.cfg", "-s",
                            f"{work}/{uds}", cmd], capture_output=True, text=True, timeout=5)
    except subprocess.TimeoutExpired:
        return ""
    return r.stdout


def pmc_can_trace(pmc_bin, work):
    """Whether this pmc can send GET PATH_TRACE_LIST at all."""
    open(f"{work}/probe.cfg", "w").write(f"[global]\nuds_address {work}/probe\n")
    r = subprocess.run([pmc_bin, "-u", "-b", "0", "-f", f"{work}/probe.cfg",
                        "-s", f"{work}/none", "GET PATH_TRACE_LIST"],
                       capture_output=True, text=True, timeout=10)
    return "not supported" not in r.stdout


def loop_announce(seq):
    """A gPTP Announce whose path trace already ends in the relay."""
    path = [LOOP_GM, RELAY_ID]
    tlv = struct.pack("!HH", 0x0008, 8 * len(path)) + b"".join(
        bytes.fromhex(c.replace(".", "")) for c in path)
    body = bytes(10) + struct.pack("!hBBBBHB", 37, 0, 100, 248, 0xfe, 0xffff, 248)
    body += bytes.fromhex(LOOP_GM.replace(".", "")) + struct.pack("!HB", 1, 0xa0)
    hdr = struct.pack("!BBHBB", 0x1b, 0x12, 34 + len(body) + len(tlv), 0, 0) + b"\x00\x08"
    hdr += bytes(12) + bytes.fromhex(LOOP_GM.replace(".", "")) + struct.pack("!HHBb", 1, seq, 5, 0)
    return hdr + body + tlv


def inject_loop(done):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind(("g0", 0))
    seq = 0
    while not done.wait(1.0):
        s.send(bytes.fromhex("0180c200000e") + s.getsockname()[4] + b"\x88\xf7" +
               loop_announce(seq))
        seq += 1
    s.close()


def port_states(pmc_bin, work, uds):
    return re.findall(r"portState\s+(\S+)", pmc(pmc_bin, work, uds, "GET PORT_DATA_SET"))


def run(label, ptp4l, pmc_bin, trace, scenario, seconds, work, bound):
    """Run the topology with one build; return its summary and check results."""
    d = os.path.join(work, f"{scenario}-{label}")
    os.makedirs(d)
    open(f"{d}/relay.cfg", "w").write(RELAY_CFG.format(thresh=THRESH, work=d))
    gm_path_trace, loop = SCENARIOS[scenario]
    open(f"{d}/gm.cfg", "w").write(END_CFG.format(
        priority1=246, thresh=THRESH, path_trace=gm_path_trace or 0, slave_only=0,
        work=d, name="gm"))
    open(f"{d}/slave.cfg", "w").write(END_CFG.format(
        priority1=248, thresh=THRESH, path_trace=1, slave_only=1, work=d, name="slave"))
    open(f"{d}/pmc.cfg", "w").write(f"[global]\nuds_address {d}/pmc\ntransportSpecific 0x1\n")

    procs = []
    cap = spawn(["tcpdump", "-Z", "root", "-Q", "out", "-i", "r1", "-w",
                            f"{d}/r1.pcap", "ether proto 0x88f7"],
                           stdout=subprocess.DEVNULL, stderr=open(f"{d}/tcpdump.log", "w"))
    time.sleep(1)
    for name, ifs in (("relay", ["r0", "r1", "r2"]), ("gm", ["g0"]), ("slave", ["s0"])):
        if name == "gm" and gm_path_trace is None:
            continue
        args = [ptp4l, "-S", "-m", "-f", f"{d}/{name}.cfg"]
        for i in ifs:
            args += ["-i", i]
        procs.append(spawn(args, stdout=open(f"{d}/{name}.log", "w"),
                           stderr=subprocess.STDOUT))
    done = threading.Event()
    injector = threading.Thread(target=inject_loop, args=(done,), daemon=True)
    if loop:
        injector.start()

    states = {n: [] for n in ("gm", "relay", "slave")}
    time.sleep(2)
    start = time.time()
    while time.time() - start < seconds:
        for n in states:
            s = " ".join(port_states(pmc_bin, d, n)) or "?"
            if s != "?" and (not states[n] or states[n][-1] != s):
                states[n].append(s)
        time.sleep(2)
    get = pmc(pmc_bin, d, "relay", "GET PATH_TRACE_LIST") if trace else ""
    parent = re.findall(r"grandmasterIdentity\s+(\S+)",
                        pmc(pmc_bin, d, "relay", "GET PARENT_DATA_SET"))
    done.set()
    if loop:
        injector.join()
    for p in procs:
        stop(p)
    time.sleep(0.5)
    stop(cap)

    frames = read_pcap(f"{d}/r1.pcap")
    forms, times, paths = {}, {}, []
    for t, f in frames:
        if f[12:14] != b"\x88\xf7":
            continue
        name, form, ann = normalize(f[14:])
        forms[form] = forms.get(form, 0) + 1
        # Intervals per message stream: Announces per grandmaster.
        times.setdefault(f"{name} gm={ann[0]}" if ann[0] else name, []).append(t)
        if name == "Announce":
            paths.append(ann)

    # Compared lines: distinct message forms, message intervals, final states.
    summary = ["# messages the relay sent on its downstream port r1"]
    for name in sorted(times):
        gaps = [b - a for a, b in zip(times[name], times[name][1:])]
        interval = round(math.log2(statistics.median(gaps))) if gaps else None
        summary.append(f"interval {name} 2^{interval} s")
    for form in sorted(forms):
        summary.append(form)
    summary.append("# port states at the end (pmc GET PORT_DATA_SET)")
    for n in ("gm", "relay", "slave"):
        summary.append(f"states {n}: " + (states[n][-1] if states[n] else "?"))
    # Shown, not compared: polling every 2 s sees transients by chance.
    info = [f"{len(frames)} frames captured"]
    info += [f"states {n} over time: " + " -> ".join(states[n]) for n in states]

    offsets = [abs(int(m)) for m in re.findall(r"master offset\s+(-?\d+)",
                                               open(f"{d}/slave.log").read())][-20:]
    med = statistics.median(offsets) if offsets else None
    synced = med is not None and med <= bound
    summary.append(f"slave synchronised through the relay: {'yes' if synced else 'no'}")
    info.append(f"slave median |master offset| of last {len(offsets)} samples: "
                f"{med} ns (bound {bound} ns)")
    checks = {}
    if "RESPONSE MANAGEMENT PATH_TRACE_LIST" in get:
        checks["get"] = re.findall(r"pathSequence\[\d+\] (\S+)", get)
        # The last forwarded Announce of the relay's grandmaster: the relay
        # forwards every Announce it receives, not only its parent's.
        own = [x for g, x in paths if g in parent]
        checks["tx"] = own[-1] if own else None
    looped = [x for _, x in paths if x and x.count(RELAY_ID) > 1]
    if looped:
        info.append(f"KNOWN ISSUE: the relay forwarded {len(looped)} Announces whose "
                    f"path trace already held it, e.g. {looped[0]} (IEEE 802.1AS-2020 "
                    f"qualifyAnnounce() item c) discards them)")
    checks["info"] = info
    return summary, checks


def main():
    try:
        opts, args = getopt.getopt(sys.argv[1:], "t:s:x:o:p:k")
    except getopt.GetoptError as e:
        usage(str(e))
    seconds, scenarios, expected, bound, keep, pmc_bin = 40, [], set(), 100000, False, None
    for o, a in opts:
        if o == "-t":
            seconds = int(a)
        elif o == "-s":
            scenarios.append(a)
        elif o == "-x":
            expected.add(a)
        elif o == "-o":
            bound = int(a)
        elif o == "-p":
            pmc_bin = os.path.abspath(a)
        elif o == "-k":
            keep = True
    if len(args) != 2:
        usage("need BEFORE and AFTER builds")
    for s in scenarios + list(expected):
        if s not in SCENARIOS:
            usage(f"unknown scenario {s}")
    if not shutil.which("tcpdump"):
        usage("tcpdump not found")
    scenarios = scenarios or list(SCENARIOS)
    builds = [("before", resolve(args[0])), ("after", resolve(args[1]))]
    pmc_bin = pmc_bin or os.path.join(os.path.dirname(builds[1][1]), "pmc")
    if not os.access(pmc_bin, os.X_OK):
        usage(f"no pmc at {pmc_bin}: build it beside the AFTER ptp4l or pass -p")

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, on_signal)
    try:
        setup_links()
        work = tempfile.mkdtemp(prefix="mt2-")
        trace = pmc_can_trace(pmc_bin, work)
    except (OSError, subprocess.SubprocessError) as e:
        usage(f"setup failed: {e}")
    try:
        failed = compare(builds, pmc_bin, trace, scenarios, expected, seconds, work, bound)
    finally:
        cleanup()
        if keep:
            print(f"work directory: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)
    print("RESULT: " + ("FAIL" if failed else "PASS"))
    sys.exit(1 if failed else 0)


def compare(builds, pmc_bin, trace, scenarios, expected, seconds, work, bound):
    failed = False
    if not trace:
        print(f"FAIL: {pmc_bin} cannot send GET PATH_TRACE_LIST, so the relay's answer "
              f"cannot be checked; pass a pmc that can with -p")
        failed = True
    for scenario in scenarios:
        result = {}
        for label, ptp4l in builds:
            print(f"== {scenario}: {label} ({ptp4l}), {seconds} s", flush=True)
            result[label] = run(label, ptp4l, pmc_bin, trace, scenario, seconds, work, bound)
        before, after = result["before"][0], result["after"][0]
        print(f"-- {scenario}: normalized output of the after build")
        print("\n".join("   " + l for l in after))
        diff = [f"-{l}" for l in before if l not in after] + \
               [f"+{l}" for l in after if l not in before]
        if diff:
            tag = "EXPECTED" if scenario in expected else "UNEXPECTED"
            print(f"-- {scenario}: {tag} DIFFERENCE, before (-) vs after (+)")
            print("\n".join("   " + l for l in diff))
            failed |= scenario not in expected
        else:
            print(f"-- {scenario}: no difference")
        failed |= check_get(scenario, result, trace) and scenario not in expected
    return failed


def check_get(scenario, result, trace):
    """Print the relay's GET against what it forwards; True on a new mismatch."""
    mismatch = {}
    for label in ("before", "after"):
        checks = result[label][1]
        for line in checks["info"]:
            print(f"-- {scenario}: {label} {line}")
        if not trace:
            continue
        if "get" not in checks:
            print(f"-- {scenario}: {label} relay GET PATH_TRACE_LIST: n/a, "
                  f"this ptp4l does not answer it")
            continue
        tx = checks["tx"] or []
        mismatch[label] = checks["get"] != tx
        print(f"-- {scenario}: {label} relay GET PATH_TRACE_LIST {checks['get']} "
              f"{'!=' if mismatch[label] else '=='} forwarded path trace {tx}")
    if "before" in mismatch and "after" not in mismatch and trace:
        print(f"-- {scenario}: UNEXPECTED: the after build no longer answers "
              f"GET PATH_TRACE_LIST")
        return True
    if mismatch.get("after") and not mismatch.get("before"):
        print(f"-- {scenario}: UNEXPECTED: the relay's GET PATH_TRACE_LIST "
              f"disagrees with the path trace it forwards")
        return True
    return False


main()
PYTHON
