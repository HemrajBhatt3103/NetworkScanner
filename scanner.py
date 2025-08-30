# Nmap Scanner
"""
Advanced Nmap Scanner with Professional Report Output
- Scan profiles (quick, regular, intense, vuln, custom, discovery)
- Validates IPs/hosts
- Detailed reporting with metadata, summary, vuln details, stats
- Saves results to timestamped report files
"""
import os

# Ensure Nmap path is included
NMAP_PATHS = [
    r"C:\Program Files (x86)\Nmap",
    r"C:\Program Files\Nmap"
]
for path in NMAP_PATHS:
    if os.path.exists(os.path.join(path, "nmap.exe")):
        os.environ["PATH"] += os.pathsep + path
        break
import sys
import time
import nmap
import ipaddress


SCAN_PROFILES = {
    "1": {
        "name": "Quick Scan (top 100 ports, no service detection)",
        "args": "-Pn -T4 -F --reason"
    },
    "2": {
        "name": "Regular Scan (important ports, service detection)",
        "args": "-Pn -T4 -sV --reason -p 21,22,23,25,53,80,110,111,135,139,143,443,445,465,587,993,995,1433,1521,2049,3306,3389,5432,5900,6379,8080,8443,9200,27017"
    },
    "3": {
        "name": "Intense Scan (all 65535 ports, service detection + OS fingerprint)",
        "args": "-Pn -T4 -sV -O -p- --reason"
    },
    "4": {
        "name": "Intense Scan + Vulnerabilities (all ports, scripts + OS detection)",
        "args": "-Pn -T4 -sV -O --script vuln -p- --reason"
    },
    "5": {
        "name": "Custom Safe Scan (important ports + vuln scripts)",
        "args": "-Pn -T3 -sV --script vuln --reason -p 21,22,25,80,110,135,139,143,443,445,3306,3389,5432,8080"
    },
    "6": {
        "name": "Network Discovery + Scan (ping sweep + quick scan)",
        "args": "-sn"   # keep discovery here
    },
}



# --- Input Validation ---
def validate_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return True  # allow hostnames too


def prompt_hosts():
    while True:
        raw = input("Enter host IP(s) or hostnames (comma-separated): ").strip()
        if not raw:
            print("Please enter at least one host.")
            continue
        hosts = [h.strip() for h in raw.split(",") if h.strip()]
        for h in hosts:
            if not validate_ip(h):
                print(f"[!] Invalid host: {h}")
                return prompt_hosts()
        return hosts


def prompt_scan_profile():
    print("\n=== Select Scan Profile ===")
    for key, val in SCAN_PROFILES.items():
        print(f" {key}. {val['name']}")
    choice = input("\nChoose scan type (1-6): ").strip()
    if choice not in SCAN_PROFILES:
        print("Invalid choice. Exiting.")
        sys.exit(1)
    return choice, SCAN_PROFILES[choice]


# --- Report Writing ---
def save_results_to_file(host, h, vulns, scan_args, profile_name, elapsed, total_ports_scanned):
    timestamp = time.strftime("%Y%m%d_%H%M%S")
    profile_short = profile_name.split()[0].lower()
    filename = f"nmap_{profile_short}_scan_{host.replace('.', '_')}_{timestamp}.txt"

    with open(filename, 'w', encoding="utf-8") as f:
        # Header Metadata
        f.write("="*70 + "\n")
        f.write("           NETWORK SECURITY SCAN REPORT\n")
        f.write("="*70 + "\n")
        f.write(f"Target Host   : {host}\n")
        f.write(f"Scan Date     : {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Scan Profile  : {profile_name}\n")
        f.write(f"Scan Arguments: {scan_args}\n")
        f.write(f"Scanner       : Nmap Network Scanner\n")
        f.write("="*70 + "\n\n")

        # Port Scan Results
        f.write("[PORT SCAN RESULTS]\n")
        f.write("-" * 70 + "\n")
        f.write(f"{'Port':<8} {'State':<10} {'Service':<15} {'Version':<25} {'Reason':<10}\n")
        f.write("-" * 70 + "\n")
        for proto in h.all_protocols():
            for port in sorted(h[proto].keys()):
                pdata = h[proto][port]
                state = pdata.get("state", "unknown")
                reason = pdata.get("reason", "")
                name = pdata.get("name", "unknown")
                product = pdata.get("product", "")
                version = pdata.get("version", "")
                product_str = f"{product} {version}".strip()
                f.write(f"{port}/{proto:<7} {state:<10} {name:<15} {product_str:<25} {reason:<10}\n")

        # OS Detection
        f.write("\n[OS DETECTION]\n")
        if "osmatch" in h and h["osmatch"]:
            f.write(" " + h["osmatch"][0].get("name", "Unknown") + "\n")
        else:
            f.write("  Unknown\n")

        # Vulnerabilities
        if vulns:
            f.write("\n[⚠️  VULNERABILITY DETAILS]\n")
            f.write("-" * 70 + "\n")
            for i, (port, script, details) in enumerate(vulns, 1):
                f.write(f"\n{i}. Port {port} - {script}\n")
                f.write(f"   Details: {details}\n")
                f.write(f"   Recommendation: Review port {port} configuration and apply security patches\n")
        else:
            f.write("\n[✅ No vulnerabilities detected]\n")

        # Security Summary
        f.write("\n" + "="*70 + "\n")
        f.write("                    SECURITY SUMMARY\n")
        f.write("="*70 + "\n")
        open_ports = sum(1 for proto in h.all_protocols()
                         for port, pdata in h[proto].items()
                         if pdata.get('state') == 'open')
        f.write(f"Open Ports Found: {open_ports}\n")
        f.write(f"Vulnerabilities : {len(vulns)}\n")
        if open_ports > 10:
            f.write("⚠️  RISK LEVEL: HIGH (Many open ports detected)\n")
        elif open_ports > 5:
            f.write("⚠️  RISK LEVEL: MEDIUM (Several open ports detected)\n")
        else:
            f.write("✅ RISK LEVEL: LOW (Few open ports detected)\n")

        # Scan Statistics
        f.write("\n" + "="*70 + "\n")
        f.write("                     SCAN STATISTICS\n")
        f.write("="*70 + "\n")
        f.write(f"Total Scan Time : {elapsed:.1f} seconds\n")
        f.write(f"Ports Scanned   : {total_ports_scanned}\n")
        f.write(f"Response Rate   : {open_ports}/{total_ports_scanned} ports open\n")
        f.write(f"Report Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")

    print(f"\n📂 Results saved to: {filename}")


# --- Discovery ---
def discover_hosts(network_range):
    nm = nmap.PortScanner()
    print(f"\n🔍 Discovering hosts in {network_range} ...")
    nm.scan(hosts=network_range, arguments='-sn')
    return nm.all_hosts()


# --- Scan ---
def run_live_nmap(host: str, args: str, profile_name: str):
    nm = nmap.PortScanner()

    print(f"\n--- Scanning {host} ---")
    print(f"Using arguments: {args}\n")

    if "-p-" in args:
        print("⚠️  This is a comprehensive scan and may take several minutes...")

    start = time.time()
    try:
        nm.scan(hosts=host, arguments=args)
    except Exception as e:
        print(f"[!] Scan error on {host}: {e}")
        return

    if host not in nm.all_hosts():
        print(f"[!] No results for {host}")
        return

    h = nm[host]

    # Collect vulnerabilities
    vulns = []
    for proto in h.all_protocols():
        for port, pdata in h[proto].items():
            script_dict = pdata.get("script", {})
            for sid, out in script_dict.items():
                vulns.append((port, sid, out.strip()))

    elapsed = time.time() - start
    total_ports_scanned = sum(len(h[proto]) for proto in h.all_protocols())

    # Save report
    save_results_to_file(host, h, vulns, args, profile_name, elapsed, total_ports_scanned)


def main():
    print("=== Advanced Live Nmap Scanner ===")
    hosts = prompt_hosts()
    choice, profile = prompt_scan_profile()

    if choice == "6":  # Discovery mode
        network = hosts[0] if len(hosts) == 1 else ",".join(hosts)
        live_hosts = discover_hosts(network)
        print(f"✅ Discovered {len(live_hosts)} live host(s): {', '.join(live_hosts)}")
        if not live_hosts:
            print("No live hosts found. Exiting.")
            return
        confirm = input("Scan discovered hosts? (y/n): ").strip().lower()
        if confirm != "y":
            return
        for host in live_hosts:
            run_live_nmap(host, "-T4 -F --reason", profile["name"])
    else:
        for host in hosts:
            run_live_nmap(host, profile["args"], profile["name"])

    print("\nDone.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nAborted by user.")
        sys.exit(1)
