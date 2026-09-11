import socket
import argparse
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed, TimeoutError as FuturesTimeoutError


# Custom/common service names.
# These override the names returned by the system service database.
SERVICE_NAMES = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP Server",
    68: "DHCP Client",
    80: "HTTP",
    110: "POP3",
    115: "SFTP/FTP",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    993: "IMAPS",
    995: "POP3S",
    1995: "PCAnywhere",
    2082: "Webmin",
    2083: "Webmin SSL",
    2086: "DirectAdmin",
    2087: "DirectAdmin SSL",
    2095: "cPanel",
    2096: "cPanel SSL",
    2222: "SSH/DirectAdmin",
    3000: "Node.js",
    3306: "MySQL",
    5000: "Flask/Node.js",
    5432: "PostgreSQL",
    5900: "VNC",
    5901: "VNC",
    8000: "HTTP Development",
    8001: "HTTP Development",
    8080: "HTTP Alternate",
    8081: "HTTP Alternate",
    8082: "HTTP Alternate",
    8443: "HTTPS Alternate",
    8888: "Java/Jetty",
    9000: "Development/Other",
    9090: "Web Interface",
    9091: "Web Interface"
}


# Derived from SERVICE_NAMES to avoid drift between the two collections.
# Sorted for deterministic scan order.
COMMON_PORTS = sorted(SERVICE_NAMES.keys())


def get_service_name(port):
    """
    Determine the service associated with a port.

    First checks our custom database.
    If not found, checks the operating system's
    built-in service database.
    """

    # Check custom names first
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]

    # Check system service database
    try:
        service = socket.getservbyport(port, "tcp")
        return service.upper()

    except OSError:
        pass

    # Nothing known
    return "Unknown"


def grab_banner(host, port, timeout=1):
    """
    Try to grab a service banner from an open TCP port.

    Connects, optionally sends a probe, and reads up to 1024 bytes.
    Returns a sanitized banner string or None.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((host, port))
            # Send a minimal probe for text-based services (HTTP, SMTP, etc.).
            # Many services send a banner immediately without a probe, so we
            # try both: wait briefly, then send newline/HEAD if needed.
            try:
                sock.sendall(b"\r\n")
            except OSError:
                pass
            try:
                data = sock.recv(1024)
                if not data:
                    return None
                # Decode, strip non-printable, truncate
                text = data.decode(errors="ignore").strip()
                # Keep only first line to avoid huge output
                text = text.splitlines()[0] if text else ""
                # Remove excessive length
                if len(text) > 120:
                    text = text[:117] + "..."
                # Filter to printable
                text = "".join(c for c in text if c.isprintable())
                return text if text else None
            except socket.timeout:
                return None
    except (socket.timeout, socket.error, OSError):
        return None
    except Exception as exc:
        print(f"[WARN] Banner grab failed for port {port}: {exc}", file=sys.stderr)
        return None


def scan_port(host, port, timeout=1):
    """
    Scan one TCP port.
    """

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(timeout)

            result = sock.connect_ex((host, port))

            if result == 0:
                return port, True

            return port, False

    except (socket.timeout, socket.error) as exc:
        # Expected network errors -> treat as closed, but log at debug level
        # Uncomment for verbose debugging:
        # print(f"[DEBUG] TCP port {port} error: {exc}", file=sys.stderr)
        return port, False

    except Exception as exc:
        print(f"[WARN] Unexpected error scanning TCP port {port}: {exc}", file=sys.stderr)
        return port, False


def scan_udp_port(host, port, timeout=1):
    """
    Scan one UDP port.

    UDP is connectionless, so detection is heuristic:
    - Send an empty datagram.
    - If we receive a response -> definitely open.
    - If we time out -> open|filtered (reported as open, common for UDP).
    - If we get ICMP Port Unreachable (ConnectionResetError / WSAECONNRESET on Windows) -> closed.

    Note: UDP scans inherently have higher false-positive rate than TCP.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            try:
                # Some systems require at least 1 byte; empty is fine for most.
                sock.sendto(b"\x00", (host, port))
            except OSError as exc:
                print(f"[WARN] UDP send failed port {port}: {exc}", file=sys.stderr)
                return port, False

            try:
                data, _ = sock.recvfrom(1024)
                # Any response means the port is open (service replied)
                return port, True
            except socket.timeout:
                # No response within timeout -> open|filtered. Treat as open.
                return port, True
            except ConnectionResetError:
                # ICMP Port Unreachable on Windows
                return port, False
            except OSError as exc:
                # errno 10054 (WSAECONNRESET) or similar -> closed
                # On Linux, ICMP unreachable may not surface; check errno
                if exc.errno in (10054, 111, 121):
                    return port, False
                # Other OSError -> treat as closed but warn
                print(f"[WARN] UDP port {port} OSError: {exc}", file=sys.stderr)
                return port, False

    except Exception as exc:
        print(f"[WARN] Unexpected error scanning UDP port {port}: {exc}", file=sys.stderr)
        return port, False


def scan_ports(host, ports, max_workers=100, timeout=1, show_progress=True, enable_banner=False, protocol="tcp"):
    """
    Scan multiple ports concurrently.

    Improvements:
    - #2 Progress indicator (throttled, thread-safe)
    - #7 Sorted output (collect then sort before printing)
    - #8 Grace timeout fallback (future.result with timeout)
    - #11 Thread-safety via lock + derived COMMON_PORTS handled at module level
    """
    ports = list(ports)
    total = len(ports)
    if total == 0:
        print("No ports to scan.")
        return []

    # Choose scan function based on protocol
    if protocol == "udp":
        scan_func = scan_udp_port
        proto_label = "UDP"
    else:
        scan_func = scan_port
        proto_label = "TCP"

    # Thread-safe collection; lock protects append (explicit, not relying on GIL)
    open_results = []  # list of (port, service, banner_or_None)
    lock = threading.Lock()
    completed = 0

    print(f"\nScanning {proto_label}...")
    print("-" * 50)

    # Progress throttling: update every ~1% or every 100 ports, whichever is larger
    progress_step = max(1, total // 100)
    if total > 1000:
        progress_step = max(progress_step, 100)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {
            executor.submit(scan_func, host, port, timeout): port
            for port in ports
        }

        for future in as_completed(futures):
            port = futures[future]
            try:
                # #8 Grace timeout: hard cap at timeout + 2s per-port beyond socket timeout
                grace = timeout + 2
                result_port, is_open = future.result(timeout=grace)
            except FuturesTimeoutError:
                print(f"\n[WARN] Port {port} scan exceeded grace timeout ({timeout + 2}s) - marking as filtered/closed", file=sys.stderr)
                is_open = False
                result_port = port
                # Try to cancel (best-effort, may already be running)
                future.cancel()
            except Exception as exc:
                print(f"[WARN] Error retrieving result for port {port}: {exc}", file=sys.stderr)
                is_open = False
                result_port = port

            banner = None
            if is_open and enable_banner and protocol == "tcp":
                banner = grab_banner(host, port, timeout=timeout)

            if is_open:
                service = get_service_name(result_port)
                with lock:
                    open_results.append((result_port, service, banner))

            completed += 1

            # #2 Progress indicator
            if show_progress:
                if completed % progress_step == 0 or completed == total:
                    pct = (completed * 100) // total
                    # Use \r to overwrite line; lock not needed for print but keep atomic
                    # For UDP we count open|filtered as open, so found count is less meaningful
                    with lock:
                        found = len(open_results)
                    sys.stdout.write(f"\rProgress: {completed}/{total} ({pct}%) - Found {found} open")
                    sys.stdout.flush()
                    if completed == total:
                        sys.stdout.write("\n")
                        sys.stdout.flush()

    # Ensure newline if progress was disabled mid-way or not completed
    if show_progress and completed != total:
        print()

    # #7 Sorted output: now print in port order after all scans complete
    open_results.sort(key=lambda x: x[0])

    for port, service, banner in open_results:
        if banner:
            print(f"[OPEN] Port {port}: {service} - \"{banner}\"")
        else:
            print(f"[OPEN] Port {port}: {service}")

    # Return sorted port numbers for compatibility; banners are handled separately
    return [port for port, _, _ in open_results], open_results


def save_results(open_ports, filename="open_ports.txt", detailed_results=None):
    """
    Save only open ports to the output file.
    If detailed_results (list of tuples) is provided, includes banners.
    """
    with open(
        filename,
        "w",
        encoding="utf-8"
    ) as file:

        if not open_ports:
            file.write(
                "No open ports found.\n"
            )
        else:
            # Prefer detailed results if available (includes banner)
            if detailed_results is not None:
                for port, service, banner in sorted(detailed_results, key=lambda x: x[0]):
                    if banner:
                        file.write(f"Port {port}: {service} - \"{banner}\"\n")
                    else:
                        file.write(f"Port {port}: {service}\n")
            else:
                for port in sorted(open_ports):
                    service = get_service_name(port)
                    file.write(
                        f"Port {port}: {service}\n"
                    )


def main():

    parser = argparse.ArgumentParser(
        description="TCP/UDP Port Scanner"
    )

    parser.add_argument(
        "--common",
        action="store_true",
        help="Scan common ports only"
    )

    parser.add_argument(
        "--start",
        type=int,
        default=1,
        help="Starting port (default: 1)"
    )

    parser.add_argument(
        "--end",
        type=int,
        default=65535,
        help="Ending port (default: 65535)"
    )

    parser.add_argument(
        "--workers",
        type=int,
        default=100,
        help="Number of concurrent workers (default: 100)"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=1,
        help="TCP/UDP connection timeout in seconds (default: 1)"
    )

    parser.add_argument(
        "--udp",
        action="store_true",
        help="Scan UDP ports (default is TCP). If not set, you will be prompted interactively for TCP/UDP/Both. UDP scan treats timeout as open|filtered."
    )

    parser.add_argument(
        "--banner",
        action="store_true",
        help="Try to grab service banners from open TCP ports (TCP only)"
    )

    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable progress indicator"
    )

    args = parser.parse_args()

    # -------------------------
    # Get target IP/hostname
    # -------------------------
    print("       Developed BY : NEVURO ")

    host_input = input(
        "Enter IP address "
        "(press Enter for 127.0.0.1): "
    ).strip()

    host = (
        host_input
        if host_input
        else "127.0.0.1"
    )

    # -------------------------
    # Validate arguments
    # -------------------------

    if args.start < 1 or args.start > 65535:
        parser.error(
            "--start must be between 1 and 65535"
        )

    if args.end < 1 or args.end > 65535:
        parser.error(
            "--end must be between 1 and 65535"
        )

    if args.start > args.end:
        parser.error(
            "--start cannot be greater than --end"
        )

    if args.workers < 1:
        parser.error(
            "--workers must be at least 1"
        )

    if args.timeout <= 0:
        parser.error(
            "--timeout must be greater than 0"
        )

    # -------------------------
    # Resolve host
    # -------------------------

    try:

        ip = socket.gethostbyname(host)

    except socket.gaierror:

        print(
            f"Error: Cannot resolve '{host}'"
        )

        return

    # -------------------------
    # Select ports
    # -------------------------

    if args.common:

        ports = COMMON_PORTS

        mode = "Common ports"

    else:

        ports = range(
            args.start,
            args.end + 1
        )

        mode = (
            f"{args.start}-{args.end}"
        )

    # -------------------------
    # Select protocol (interactive)
    # -------------------------
    # CLI --udp is a shortcut to skip the prompt (useful for scripting).
    # Otherwise prompt after IP: TCP / UDP / Both
    if args.udp:
        protocols = ["udp"]
    else:
        print("\nSelect scan type:")
        print("  1) TCP")
        print("  2) UDP")
        print("  3) Both (TCP + UDP)")
        choice = input("Enter choice [1-3] (default 1 - TCP): ").strip().lower()

        if choice in ("1", "tcp", ""):
            protocols = ["tcp"]
        elif choice in ("2", "udp"):
            protocols = ["udp"]
        elif choice in ("3", "both", "tcp+udp", "udp+tcp", "tcp/udp", "udp/tcp"):
            protocols = ["tcp", "udp"]
        else:
            print("Invalid choice, defaulting to TCP.")
            protocols = ["tcp"]

    if args.banner and "udp" in protocols and "tcp" not in protocols:
        print("Warning: --banner is TCP-only and will be ignored for UDP scans.", file=sys.stderr)
    elif args.banner and len(protocols) == 2:
        print("Note: --banner will only apply to TCP scan.", file=sys.stderr)

    # -------------------------
    # Header
    # -------------------------

    proto_label = "+".join(p.upper() for p in protocols)

    print("=" * 55)
    print(f"{proto_label} PORT SCANNER")
    print("=" * 55)

    print(f"Target : {host}")
    print(f"IP     : {ip}")
    print(f"Mode   : {mode} ({proto_label})")
    print(f"Workers: {args.workers}")
    print(f"Timeout: {args.timeout}s")
    if args.banner:
        print(f"Banner : enabled (TCP only)")

    print("=" * 55)

    # -------------------------
    # Scan (supports Both)
    # -------------------------

    combined_results = []  # list of (port, service, banner, protocol)
    for protocol in protocols:
        scan_result = scan_ports(
            ip,
            ports,
            max_workers=args.workers,
            timeout=args.timeout,
            show_progress=not args.no_progress,
            enable_banner=args.banner,
            protocol=protocol
        )
        if isinstance(scan_result, tuple):
            open_ports, detailed = scan_result
        else:
            open_ports, detailed = scan_result, None

        # detailed is list of (port, service, banner)
        if detailed is not None:
            for port, service, banner in detailed:
                combined_results.append((port, service, banner, protocol))
        else:
            for port in open_ports:
                service = get_service_name(port)
                combined_results.append((port, service, None, protocol))

    # Sort by protocol then port for deterministic file/summary
    combined_results.sort(key=lambda x: (x[3], x[0]))

    # -------------------------
    # Save results
    # -------------------------

    if len(protocols) == 1:
        # Single protocol: keep backward-compatible format
        single_protocol = protocols[0]
        # Rebuild detailed without protocol for save_results
        detailed_single = [(p, s, b) for p, s, b, _ in combined_results]
        open_ports_single = [p for p, _, _, _ in combined_results]
        save_results(
            open_ports_single,
            "open_ports.txt",
            detailed_results=detailed_single
        )
    else:
        # Both: write with protocol prefix
        with open("open_ports.txt", "w", encoding="utf-8") as file:
            if not combined_results:
                file.write("No open ports found.\n")
            else:
                for port, service, banner, proto in combined_results:
                    if banner:
                        file.write(f"Port {port}/{proto.upper()}: {service} - \"{banner}\"\n")
                    else:
                        file.write(f"Port {port}/{proto.upper()}: {service}\n")

    # -------------------------
    # Summary
    # -------------------------

    print("\n" + "=" * 55)
    print("SCAN COMPLETE")
    print("=" * 55)

    if combined_results:

        print(
            f"Found {len(combined_results)} "
            "open port(s):\n"
        )

        for port, service, banner, proto in combined_results:
            prefix = f"Port {port}/{proto.upper()}" if len(protocols) > 1 else f"Port {port}"
            if banner:
                print(f"{prefix}: {service} - \"{banner}\"")
            else:
                print(f"{prefix}: {service}")

    else:

        print("No open ports found.")

    print(
        "\nResults saved to: open_ports.txt"
    )

    print("=" * 55)


if __name__ == "__main__":
    main()
