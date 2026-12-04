#!/usr/bin/env python3
import argparse
import ipaddress
import random
import re
import socket
import sys
import time

DEFAULT_TIMEOUT = 2.0
DEFAULT_MAX_HOPS = 30
DEFAULT_PORTS = {"tcp": 80, "udp": 33434}

WHOIS_PORT = 43
WHOIS_TIMEOUT = 4.0
IANA_SERVER = "whois.iana.org"
CYMRU_SERVER = "whois.cymru.com"


def whois_query(server, query):
    data = b""
    try:
        with socket.create_connection((server, WHOIS_PORT), timeout=WHOIS_TIMEOUT) as s:
            s.settimeout(WHOIS_TIMEOUT)
            s.sendall(query.encode("utf-8", "ignore") + b"\r\n")
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
    except (OSError, socket.timeout):
        pass
    return data.decode("utf-8", "ignore")


def find_rir_server(ip):
    resp = whois_query(IANA_SERVER, ip)
    m = re.search(r"(?im)^\s*(?:refer|whois)\s*:\s*(\S+)", resp)
    return m.group(1).lower() if m else None


def parse_origin(text):
    m = re.search(r"(?im)^\s*(?:origin|originas)\s*:\s*(?:AS)?(\d+)", text)
    if m:
        return m.group(1)
    m = re.search(r"(?im)^\s*aut-num\s*:\s*(?:AS)?(\d+)", text)
    if m:
        return m.group(1)
    return None


def build_rir_query(server, ip):
    if "arin" in server:
        return "n + " + ip
    if "apnic" in server:
        return "-V Md5.5.7 " + ip
    return ip


def cymru_lookup(ip):
    resp = whois_query(CYMRU_SERVER, " -v " + ip)
    for line in resp.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if parts and parts[0].isdigit():
            return parts[0]
    return None


_as_cache = {}
_rir_cache = {}


def get_asn(ip):
    if ip in _as_cache:
        return _as_cache[ip]

    result = "-"
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback or addr.is_link_local \
                or addr.is_reserved or addr.is_multicast:
            _as_cache[ip] = result
            return result
    except ValueError:
        _as_cache[ip] = result
        return result

    asn = None
    try:
        server = find_rir_server(ip)
        if server:
            resp = whois_query(server, build_rir_query(server, ip))
            asn = parse_origin(resp)
        if not asn:
            asn = cymru_lookup(ip)
    except Exception:
        asn = None

    if asn:
        result = asn
    _as_cache[ip] = result
    return result


def make_packet(dst, ttl, proto, port, seq):
    from scapy.all import IP, ICMP, TCP, UDP

    ip = IP(dst=dst, ttl=ttl)
    if proto == "icmp":
        return ip / ICMP(id=random.randint(1, 65535), seq=seq)
    if proto == "tcp":
        return ip / TCP(sport=random.randint(20000, 60000), dport=port, flags="S",
                        seq=random.randint(0, 2 ** 32 - 1))
    return ip / UDP(sport=random.randint(20000, 60000), dport=port)


def probe(dst, ttl, proto, port, timeout):
    from scapy.all import sr1, ICMP, TCP

    pkt = make_packet(dst, ttl, proto, port, ttl)
    start = time.perf_counter()
    reply = sr1(pkt, timeout=timeout, verbose=0)
    elapsed = (time.perf_counter() - start) * 1000.0

    if reply is None:
        return None, None, False

    src = reply.src
    reached = False

    if reply.haslayer(ICMP):
        icmp_type = reply[ICMP].type
        if icmp_type == 11:          # Time Exceeded - промежуточный узел
            reached = False
        elif icmp_type == 0:         # Echo Reply - цель достигнута (icmp)
            reached = True
        elif icmp_type == 3:         # Destination Unreachable (в т.ч. port unreachable для udp)
            reached = True
        else:
            reached = (src == dst)
    elif reply.haslayer(TCP):        # SYN-ACK или RST - цель достигнута (tcp)
        reached = True
    else:
        reached = (src == dst)

    return src, elapsed, reached


def parse_args():
    parser = argparse.ArgumentParser(
        prog="traceroute",
        usage="traceroute [OPTIONS] IP_ADDRESS {tcp|udp|icmp}",
    )
    parser.add_argument("-t", 
                        dest="timeout", 
                        type=float, 
                        default=DEFAULT_TIMEOUT,
                        help="таймаут ожидания ответа в секундах (по умолчанию 2)")
    parser.add_argument("-p", 
                        dest="port", 
                        type=int, 
                        default=None,
                        help="порт (для tcp или udp)")
    parser.add_argument("-n", 
                        dest="max_requests", 
                        type=int, 
                        default=DEFAULT_MAX_HOPS,
                        help="максимальное количество запросов")
    parser.add_argument("-v", 
                        dest="verbose", 
                        action="store_true",
                        help="выводить номер автономной системы")
    parser.add_argument("ip", 
                        metavar="IP_ADDRESS", 
                        help="целевой IP-адрес")
    parser.add_argument("proto", 
                        choices=["tcp", "udp", "icmp"], 
                        help="протокол")
    args = parser.parse_args()

    if args.timeout <= 0:
        parser.error("таймаут должен быть положительным")
    if args.max_requests <= 0:
        parser.error("количество запросов должно быть положительным")
    if args.port is not None and not (0 < args.port < 65536):
        parser.error("некорректный порт")
    return args


def main():
    args = parse_args()

    try:
        dst = socket.gethostbyname(args.ip)
    except OSError:
        print("Некорректный адрес: " + args.ip, file=sys.stderr)
        return 1

    port = args.port if args.port is not None else DEFAULT_PORTS.get(args.proto, 0)

    try:
        for ttl in range(1, args.max_requests + 1):
            ip, ms, reached = probe(dst, ttl, args.proto, port, args.timeout)

            if ip is None:
                print("%d *" % ttl, flush=True)
                continue

            line = "%d %s %.2f ms" % (ttl, ip, ms)
            if args.verbose:
                line += " " + get_asn(ip)
            print(line, flush=True)

            if reached:
                break
    except PermissionError:
        print("Недостаточно прав: запустите от имени администратора (sudo)", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
