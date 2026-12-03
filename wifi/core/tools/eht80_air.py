# SPDX-License-Identifier: ISC
"""Check phase-labelled LAN samples for observed EHT80 traffic in both directions.

The LAN prefix and iperf3 server are operator-supplied so the repository does not
encode a private test environment.
"""
import argparse
import ipaddress
import json
import math
import re
from collections import Counter
from pathlib import Path


def count(value):
    if type(value) is int and value >= 0:
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        return int(value)
    return None


def delta(first, last):
    a, b = count(first), count(last)
    return b - a if a is not None and b is not None and b >= a else None


def association(row, peer, bssid, lan_network):
    ap = row.get("ap") or {}
    radio = ap.get("radio") or {}
    start = count(ap.get("associated_at_boottime_ns"))
    frequency = radio.get("frequency_mhz")
    uuid = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
    boot, dut_boot, ip = ap.get("boot"), row.get("dut_boot"), row.get("en1_ip")
    try:
        address = ipaddress.IPv4Address(ip)
    except (ValueError, TypeError):
        return None
    ch, center = radio.get("channel"), radio.get("center_mhz")
    if (not re.fullmatch(uuid, str(boot)) or not re.fullmatch(uuid, str(dut_boot)) or
            str(row.get("en1_mac")).lower() != peer or address not in lan_network or
            address in (lan_network.network_address, lan_network.broadcast_address) or
            ap.get("association_bracketed") is not True or
            row.get("read_rc") != 0 or ap.get("status") != "present" or
            ap.get("associated") is not True or ap.get("authorized") is not True or
            str(ap.get("peer")).lower() != peer or str(ap.get("bssid")).lower() != bssid or
            not ap.get("interface") or not start or type(frequency) is not int or
            not 5000 <= frequency < 5925 or type(ch) is not int or 5000 + 5*ch != frequency or
            type(center) is not int or abs(center-frequency) not in (10, 30) or radio.get("width_mhz") != 80):
        return None
    return (ap["interface"], start, ch, frequency, bssid, peer, boot, dut_boot, ip, center)


def ap_eht80(ap, side):
    iw = ap.get("ap_" + side) or {}
    iwinfo = (ap.get("iwinfo") or {}).get(side) or {}
    rate = iw.get("reported") or ""
    modes = re.findall(r"\b(HE|VHT|EHT)-MCS\s+(\d+)\b", rate, re.I)
    widths = re.findall(r"\b(20|40|80|160|320)\s*MHz\b", rate, re.I)
    streams = re.findall(r"\bEHT-NSS\s+(\d+)\b", rate, re.I)
    return (re.match(r"^[0-9]+(?:\.[0-9]+)?\s+MBit/s\b", rate) is not None and
            float(rate.split()[0]) > 0 and not re.search(r"80\s*[+p]\s*80", rate, re.I) and
            len(modes) == 1 and modes[0][0].upper() == "EHT" and
            0 <= int(modes[0][1]) <= 13 and widths == ["80"] and
            len(streams) == 1 and streams[0] in ("1", "2") and
            iw.get("explicit_width_mhz") == 80 and iwinfo.get("eht") is True and
            all(iwinfo.get(k) is False for k in ("ht", "vht", "he")) and iwinfo.get("mhz") == 80 and
            count(iwinfo.get("rate")) not in (None, 0) and count(iwinfo.get("mcs")) in range(14) and
            count(iwinfo.get("nss")) in (1, 2))


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def active_transfer(wrapper, phase, ip, a, b, iperf_server):
    """Require both samples inside contiguous positive TCP intervals, on the DUT clock."""
    doc = wrapper.get("result") or {}
    start = doc.get("start") or {}
    config = start.get("test_start") or {}
    connected = start.get("connected") or []
    received = (doc.get("end") or {}).get("sum_received") or {}
    if (wrapper.get("rc") != 0 or doc.get("error") or not count(received.get("bytes")) or
            config.get("protocol") != "TCP" or config.get("reverse") != int(phase == "down") or
            config.get("bidir") or config.get("omit") != 0 or not connected or
            len(connected) != config.get("num_streams") or
            any(c.get("local_host") != ip or c.get("remote_host") != iperf_server for c in connected)):
        return False
    epoch = count((start.get("timestamp") or {}).get("timesecs"))
    if epoch is None:
        return False
    for row in (a, b):
        if count(row.get("dut_unix")) is None or not number(row.get("sample_elapsed_s")) or row["sample_elapsed_s"] < 0:
            return False
    # iperf and date report whole seconds. Expand both ends against all possible
    # subsecond alignments, including the time spent reading the AP after en1.
    left = a["dut_unix"] - a["sample_elapsed_s"] - epoch - 1
    right = b["dut_unix"] + b["sample_elapsed_s"] - epoch + 1
    if not 0 <= left < right:
        return False
    cursor = left
    for interval in doc.get("intervals", []):
        block = interval.get("sum") or {}
        begin, end = block.get("start"), block.get("end")
        if not number(begin) or not number(end) or end <= begin:
            return False
        if end <= left:
            continue
        if (begin > cursor + 0.000001 or block.get("omitted") is not False or
                block.get("sender") is not (phase == "up") or not count(block.get("bytes"))):
            return False
        cursor = max(cursor, end)
        if cursor >= right:
            return True
    return False


def summarize(rows, peer, bssid, flows, lan_network, iperf_server):
    peer, bssid = peer.lower(), bssid.lower()
    groups = {}
    rejected = Counter()
    for a, b in zip(rows, rows[1:]):
        phase = b.get("phase")
        if phase not in ("down", "up") or a.get("phase") != phase:
            continue
        key = association(a, peer, bssid, lan_network)
        if not key or association(b, peer, bssid, lan_network) != key:
            rejected["association_or_boot_unverified"] += 1
            continue
        if not active_transfer(flows.get(phase) or {}, phase, key[8], a, b, iperf_server):
            rejected["outside_verified_tcp_intervals"] += 1
            continue
        ta, tb = a.get("t"), b.get("t")
        if not all(type(t) in (float, int) and math.isfinite(t) for t in (ta, tb)) or tb <= ta:
            rejected["unordered_samples"] += 1
            continue
        side, nic = ("tx", "rx") if phase == "down" else ("rx", "tx")
        ap = b["ap"]
        if not all(delta(a["ap"].get(side + "_" + field), ap.get(side + "_" + field))
                   for field in ("bytes", "packets")):
            rejected["no_ap_traffic_delta"] += 1
            continue
        if not delta((a.get("en1") or {}).get(nic), (b.get("en1") or {}).get(nic)):
            rejected["no_en1_traffic_delta"] += 1
            continue
        evidence = groups.setdefault(key, {"down": 0, "up": 0, "ap_eht80_down_windows": 0,
                                           "ap_eht80_up_windows": 0, "acked_eht80_tx_windows": 0})
        if not ap_eht80(a["ap"], side) or not ap_eht80(ap, side):
            rejected["eht80_rate_unverified"] += 1
            continue
        if not all(delta(a["ap"]["iwinfo"][side].get(field), ap["iwinfo"][side].get(field))
                   for field in ("bytes", "packets")):
            rejected["no_iwinfo_traffic_delta"] += 1
            continue
        evidence["ap_eht80_" + phase + "_windows"] += 1
        # Downlink additionally needs the DUT RX vector for its peer IP frames.
        # Uplink is measured at the receiving AP. Host TXS is optional and
        # sparse: report it separately, never promote the requested TX rate.
        if phase == "down" and not delta(a.get("EhtRx80"), b.get("EhtRx80")):
            rejected["no_peer_eht80_rx_vector_delta"] += 1
            continue
        evidence[phase] += 1
        if phase == "up" and delta(a.get("EhtTx80Ack"), b.get("EhtTx80Ack")):
            evidence["acked_eht80_tx_windows"] += 1
    result = [dict(interface=k[0], association_ns=k[1], channel=k[2], frequency_mhz=k[3],
                   bssid=k[4], peer=k[5], ap_boot=k[6], dut_boot=k[7], en1_ip=k[8],
                   center_mhz=k[9], **v) for k, v in groups.items()]
    return {"observed_bidirectional_eht80": any(v["down"] and v["up"] for v in groups.values()),
            "associations": result, "rejected_windows": dict(rejected)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path, help="LAN samples.jsonl")
    parser.add_argument("--peer", required=True, help="DUT Wi-Fi MAC")
    parser.add_argument("--bssid", required=True, help="5 GHz AP BSSID")
    parser.add_argument("--lan-network", required=True, type=ipaddress.IPv4Network,
                        help="Expected DUT IPv4 prefix, for example 10.0.0.0/24")
    parser.add_argument("--iperf-server", required=True,
                        help="iperf3 server IPv4 address expected in captured flows")
    args = parser.parse_args()
    try:
        flows = {side: json.loads(args.samples.with_name(side + ".json").read_text()) for side in ("down", "up")}
        with args.samples.open() as stream:
            report = summarize(
                [json.loads(line) for line in stream if line.strip()],
                args.peer,
                args.bssid,
                flows,
                args.lan_network,
                args.iperf_server,
            )
    except (OSError, ValueError) as exc:
        report = {"observed_bidirectional_eht80": False, "error": str(exc)}
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["observed_bidirectional_eht80"] else 1)
