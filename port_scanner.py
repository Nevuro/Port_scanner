import socket
import argparse
import json
import sys
import threading
import time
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


# Human-readable output goes to stderr when --json is on, so stdout carries
# only the JSON array.
_OUTPUT_STREAM = sys.stdout


def emit(message=""):
    """Print one human-readable line on the current output stream."""
    print(message, file=_OUTPUT_STREAM)


def emit_progress(text):
    """Write a progress fragment without a trailing newline."""
    _OUTPUT_STREAM.write(text)
    _OUTPUT_STREAM.flush()


def ask(prompt_text):
    """Prompt for input on the human-readable stream."""
    if _OUTPUT_STREAM is sys.stdout:
        return input(prompt_text)
    _OUTPUT_STREAM.write(prompt_text)
    _OUTPUT_STREAM.flush()
    return input()


def set_json_output(enabled):
    """Route human-readable output to stderr so stdout stays machine-readable."""
    global _OUTPUT_STREAM
    _OUTPUT_STREAM = sys.stderr if enabled else sys.stdout


def remaining_timeout(timeout, deadline):
    """Socket timeout for one attempt, or None when the scan budget is spent.

    deadline is an absolute time.monotonic() value for the whole scan, so a
    large sweep stops when the budget runs out instead of allowing each port
    its own full timeout.
    """
    if deadline is None:
        return timeout

    left = deadline - time.monotonic()
    if left <= 0:
        return None

    return min(timeout, left)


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


def grab_banner(host, port, timeout=1, deadline=None):
    """
    Try to grab a service banner from an open TCP port.

    Connects, optionally sends a probe, and reads up to 1024 bytes.
    Returns a sanitized banner string or None.
    """
    effective = remaining_timeout(timeout, deadline)
    if effective is None:
        return None

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(effective)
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


def scan_port(host, port, timeout=1, deadline=None):
    """
    Scan one TCP port.

    Returns (port, is_open). Nothing is printed here: the caller prints, so the
    result can be collected, piped or tested.
    """
    effective = remaining_timeout(timeout, deadline)
    if effective is None:
        return port, False

    try:
        with socket.socket(
            socket.AF_INET,
            socket.SOCK_STREAM
        ) as sock:

            sock.settimeout(effective)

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


def scan_udp_port(host, port, timeout=1, deadline=None):
    """
    Scan one UDP port.

    UDP is connectionless, so detection is heuristic:
    - Send an empty datagram.
    - If we receive a response -> definitely open.
    - If we time out -> open|filtered (reported as open, common for UDP).
    - If we get ICMP Port Unreachable (ConnectionResetError / WSAECONNRESET on Windows) -> closed.

    Note: UDP scans inherently have higher false-positive rate than TCP.
    """
    effective = remaining_timeout(timeout, deadline)
    if effective is None:
        return port, False

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(effective)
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


def scan_ports(host, ports, max_workers=100, timeout=1, show_progress=True, enable_banner=False, protocol="tcp", deadline=None):
    """
    Scan multiple ports concurrently.

    deadline is an absolute time.monotonic() value for the whole scan. Once it
    passes no more ports are submitted and each worker shortens its own socket
    timeout to what is left, so a /24 sweep stops on time instead of running a
    full timeout per port past the limit.

    Returns (sorted_open_ports, [(port, service, banner), ...]).
    """
    ports = list(ports)
    if not ports:
        emit("No ports to scan.")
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

    emit(f"\nScanning {proto_label}...")
    emit("-" * 50)

    futures = {}
    skipped = 0
    executor = ThreadPoolExecutor(max_workers=max_workers)

    try:
        for port in ports:
            if deadline is not None and time.monotonic() >= deadline:
                skipped += 1
                continue
            futures[executor.submit(scan_func, host, port, timeout, deadline)] = port

        total = len(futures)

        budget_hit = skipped > 0

        # Progress throttling: update every ~1% or every 100 ports, whichever is larger
        progress_step = max(1, total // 100) if total else 1
        if total > 1000:
            progress_step = max(progress_step, 100)

        for future in as_completed(futures):
            port = futures[future]
            try:
                # Grace timeout: hard cap at timeout + 2s per-port beyond socket timeout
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
                banner = grab_banner(host, port, timeout=timeout, deadline=deadline)

            if is_open:
                service = get_service_name(result_port)
                with lock:
                    open_results.append((result_port, service, banner))

            completed += 1

            # Progress indicator
            if show_progress and total:
                if completed % progress_step == 0 or completed == total:
                    pct = (completed * 100) // total
                    # For UDP we count open|filtered as open, so found count is less meaningful
                    with lock:
                        found = len(open_results)
                    emit_progress(f"\rProgress: {completed}/{total} ({pct}%) - Found {found} open")
                    if completed == total:
                        emit_progress("\n")
    except KeyboardInterrupt:
        # Drop the queued ports and do not wait for in-flight connects.
        for pending in futures:
            pending.cancel()
        try:
            executor.shutdown(wait=False, cancel_futures=True)
        except TypeError:
            # cancel_futures is Python 3.9+; the cancel() loop above covers 3.8
            executor.shutdown(wait=False)
        emit("\nInterrupted - unfinished ports were dropped.")
        raise
    else:
        executor.shutdown(wait=True)

    # Ports that ran out of budget return immediately as closed, so say so.
    if deadline is not None and time.monotonic() >= deadline:
        budget_hit = True

    if budget_hit:
        emit(
            f"[WARN] Scan budget reached: {skipped} port(s) never started, "
            "and ports with no time left were reported as closed."
        )

    # Ensure newline if progress was disabled mid-way or not completed
    if show_progress and total and completed != total:
        emit()

    # Sorted output: print in port order after all scans complete
    open_results.sort(key=lambda x: x[0])

    for port, service, banner in open_results:
        if banner:
            emit(f"[OPEN] Port {port}: {service} - \"{banner}\"")
        else:
            emit(f"[OPEN] Port {port}: {service}")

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
        "--budget",
        type=float,
        default=0,
        help="Total seconds allowed for the whole scan; ports left when it runs out are not scanned (default: 0 = no limit)"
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

    parser.add_argument(
        "--json",
        action="store_true",
        help="Print a JSON array of {port, protocol, state, service, banner} on stdout and nothing else (progress and headers go to stderr)"
    )

    args = parser.parse_args()

    # With --json, stdout carries only the JSON array.
    set_json_output(args.json)

    # -------------------------
    # Get target IP/hostname
    # -------------------------
    emit("       Developed BY : NEVURO ")

    host_input = ask(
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

    if args.budget < 0:
        parser.error(
            "--budget cannot be negative"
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
    # --json also skips it, defaulting to TCP, so a piped run needs only the host.
    if args.udp:
        protocols = ["udp"]
    elif args.json:
        protocols = ["tcp"]
        print("--json: scanning TCP (pass --udp for UDP)", file=sys.stderr)
    else:
        emit("\nSelect scan type:")
        emit("  1) TCP")
        emit("  2) UDP")
        emit("  3) Both (TCP + UDP)")
        choice = ask("Enter choice [1-3] (default 1 - TCP): ").strip().lower()

        if choice in ("1", "tcp", ""):
            protocols = ["tcp"]
        elif choice in ("2", "udp"):
            protocols = ["udp"]
        elif choice in ("3", "both", "tcp+udp", "udp+tcp", "tcp/udp", "udp/tcp"):
            protocols = ["tcp", "udp"]
        else:
            emit("Invalid choice, defaulting to TCP.")
            protocols = ["tcp"]

    if args.banner and "udp" in protocols and "tcp" not in protocols:
        print("Warning: --banner is TCP-only and will be ignored for UDP scans.", file=sys.stderr)
    elif args.banner and len(protocols) == 2:
        print("Note: --banner will only apply to TCP scan.", file=sys.stderr)

    # -------------------------
    # Header
    # -------------------------

    proto_label = "+".join(p.upper() for p in protocols)

    emit("=" * 55)
    emit(f"{proto_label} PORT SCANNER")
    emit("=" * 55)

    emit(f"Target : {host}")
    emit(f"IP     : {ip}")
    emit(f"Mode   : {mode} ({proto_label})")
    emit(f"Workers: {args.workers}")
    emit(f"Timeout: {args.timeout}s")
    if args.budget > 0:
        emit(f"Budget : {args.budget}s for the whole scan")
    if args.banner:
        emit(f"Banner : enabled (TCP only)")

    emit("=" * 55)

    # -------------------------
    # Scan (supports Both)
    # -------------------------

    # One deadline for every protocol in this run.
    deadline = time.monotonic() + args.budget if args.budget > 0 else None

    combined_results = []  # list of (port, service, banner, protocol)
    try:
        for protocol in protocols:
            scan_result = scan_ports(
                ip,
                ports,
                max_workers=args.workers,
                timeout=args.timeout,
                show_progress=not args.no_progress,
                enable_banner=args.banner,
                protocol=protocol,
                deadline=deadline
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
    except KeyboardInterrupt:
        # Nothing was scanned to completion; leave the previous results file alone.
        print("\nScan cancelled.", file=sys.stderr)
        return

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
    # Machine-readable output
    # -------------------------

    if args.json:
        payload = [
            {
                "port": port,
                "protocol": proto,
                "state": "open" if proto == "tcp" else "open|filtered",
                "service": service,
                "banner": banner
            }
            for port, service, banner, proto in combined_results
        ]
        print(json.dumps(payload, indent=2))

    # -------------------------
    # Summary
    # -------------------------

    emit("\n" + "=" * 55)
    emit("SCAN COMPLETE")
    emit("=" * 55)

    if combined_results:

        emit(
            f"Found {len(combined_results)} "
            "open port(s):\n"
        )

        for port, service, banner, proto in combined_results:
            prefix = f"Port {port}/{proto.upper()}" if len(protocols) > 1 else f"Port {port}"
            if banner:
                emit(f"{prefix}: {service} - \"{banner}\"")
            else:
                emit(f"{prefix}: {service}")

    else:

        emit("No open ports found.")

    emit(
        "\nResults saved to: open_ports.txt"
    )

    emit("=" * 55)


if __name__ == "__main__":
    main()
