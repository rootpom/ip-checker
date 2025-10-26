#!/usr/bin/env python3
"""
Ultimate IP Lookup Tool - The most comprehensive IP intelligence CLI
Features: Multi-source aggregation, security analysis, performance testing, export capabilities
"""

from __future__ import annotations
import requests
import json
import sys
import time
import socket
import argparse
import os
import subprocess
import re
from datetime import datetime
from typing import Dict, List, Optional, Tuple, Any
import concurrent.futures

# Try to import optional dependencies
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.layout import Layout
    from rich.tree import Tree
    from rich import box
    from rich.syntax import Syntax
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False
    print("⚠️  Install 'rich' for enhanced UI: pip install rich")

console = Console() if RICH_AVAILABLE else None


class IPLookup:
    """Advanced IP Lookup with multiple data sources and analysis"""
    
    def __init__(self, verbose=False, timeout=10):
        self.verbose = verbose
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Ultimate-IP-Lookup-Tool/2.0'
        })
    
    # --- HACKER LOOK OVERHAUL ---
    def print_banner(self):
        """Display stylized NEON ASCII banner."""
        
        # New, high-contrast ASCII art for a "hacker" feel
        banner = r"""
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║   ██╗██████╗     ██╗      ██████╗  ██████╗ ██╗  ██╗██╗   ██╗██████╗  ║
    ║   ██║██╔══██╗    ██║     ██╔═══██╗██╔═══██╗██║ ██╔╝██║   ██║██╔══██╗ ║
    ║   ██║██████╔╝    ██║     ██║   ██║██║   ██║█████╔╝ ██║   ██║██████╔╝ ║
    ║   ██║██╔═══╝     ██║     ██║   ██║██║   ██║██╔═██╗ ██║   ██║██╔═══╝  ║
    ║   ██║██║         ███████╗╚██████╔╝╚██████╔╝██║  ██╗╚██████╔╝██║      ║
    ║   ╚═╝╚═╝         ╚══════╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚═╝      ║
    ║                                                               ║
    ║              Ultimate IP Intelligence & Analysis              ║
    ║                        v2.0.0 - 2025                         ║
    ╚═══════════════════════════════════════════════════════════════╝
"""
        # Using specific color styles: bright_cyan for the frame, bold_green for text.
        if RICH_AVAILABLE:
            console.print(
                Panel(
                    banner, 
                    title="[bold magenta]STATUS: ACTIVE[/bold magenta]", 
                    border_style="bright_cyan", 
                    box=box.DOUBLE_EDGE
                ),
                style="bold green"
            )
        else:
            print(banner)
    
    def _get_ip_from_source(self, source: str) -> Optional[str]:
        """Worker function to fetch IP from a single source."""
        try:
            response = self.session.get(source, timeout=3) # Shorter timeout for quick sources
            response.raise_for_status()
            
            if 'json' in source:
                return response.json().get('ip')
            else:
                return response.text.strip()
        except Exception:
            return None

    def get_public_ip(self) -> Optional[str]:
        """Get public IP with concurrent fallback sources (Parallelized)"""
        sources = [
            'https://api.ipify.org?format=json',
            'https://api64.ipify.org?format=json',
            'https://ifconfig.me/ip',
            'https://icanhazip.com',
            'https://ident.me'
        ]
        
        # Use ThreadPoolExecutor to run all requests concurrently
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(sources)) as executor:
            futures = [executor.submit(self._get_ip_from_source, source) for source in sources]
            
            for future in concurrent.futures.as_completed(futures):
                ip = future.result()
                if ip:
                    # Cancel any remaining futures and return the first successful result
                    executor.shutdown(wait=False, cancel_futures=True)
                    return ip
        
        return None
    
    def get_ip_api_data(self, ip: str) -> Dict:
        """Get data from ip-api.com (Uses human-readable fields)"""
        fields = "status,message,continent,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query,mobile,proxy,hosting"
        url = f'http://ip-api.com/json/{ip}?fields={fields}'
        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            return {'error': str(e)}
    
    def get_ipinfo_data(self, ip: str) -> Dict:
        """Get data from ipinfo.io"""
        url = f'https://ipinfo.io/{ip}/json'
        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            return {'error': str(e)}
    
    def get_ipwhois_data(self, ip: str) -> Dict:
        """Get WHOIS data from ipwhois.app"""
        url = f'https://ipwhois.app/json/{ip}'
        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            return {'error': str(e)}
    
    def get_abuse_ipdb_data(self, ip: str, api_key: Optional[str] = None) -> Dict:
        """Check IP reputation on AbuseIPDB (requires API key)"""
        if not api_key:
            return {'error': 'API key required'}
        
        url = 'https://api.abuseipdb.com/api/v2/check'
        headers = {'Key': api_key, 'Accept': 'application/json'}
        params = {'ipAddress': ip, 'maxAgeInDays': '90'}
        
        try:
            response = self.session.get(url, headers=headers, params=params, timeout=self.timeout)
            response.raise_for_status()
            return response.json().get('data', {})
        except Exception as e:
            # Check for specific API error messages
            try:
                err_json = response.json()
                return {'error': err_json.get('errors')[0].get('detail', 'API Error')}
            except:
                return {'error': str(e)}
    
    def reverse_dns_lookup(self, ip: str) -> str:
        """Perform reverse DNS lookup"""
        try:
            hostname = socket.gethostbyaddr(ip)
            return hostname[0]
        except socket.herror:
            return "No PTR record"
        except Exception as e:
            return f"Error: {str(e)}"
    
    def ping_test(self, ip: str, count: int = 4) -> Dict:
        """Perform system ICMP ping test (True ICMP test)"""
        param = '-n' if os.name == 'nt' else '-c'
        command = ['ping', param, str(count), ip]
        
        try:
            # Run ping command
            result = subprocess.run(
                command, 
                capture_output=True, 
                text=True, 
                timeout=self.timeout,
                check=True # Raise error for non-zero exit code (e.g., target unreachable)
            )
            
            # Parse output (simplified for reliability across OS)
            output = result.stdout
            
            # Find RTT min/avg/max statistics
            match = re.search(r'min/avg/max/(stddev)? = ([\d.]+)/([\d.]+)/([\d.]+)', output)
            
            if match:
                stats = match.groups()
                return {
                    'sent': count,
                    'received': count, # Assuming successful run implies all sent/received in basic test
                    'lost': 0,
                    'min': float(stats[1]),
                    'avg': float(stats[2]),
                    'max': float(stats[3])
                }
            
            # Fallback for systems where regex fails (e.g., Mac OS X, non-English)
            if '100% packet loss' in output:
                 return {'error': '100% packet loss'}
            
            return {'error': 'Failed to parse ping output'}
            
        except subprocess.TimeoutExpired:
            return {'error': f'Ping timeout after {self.timeout}s'}
        except subprocess.CalledProcessError as e:
             # Target unreachable or network error
             if '100% packet loss' in e.stdout:
                 return {'error': '100% packet loss'}
             return {'error': 'Target unreachable'}
        except Exception as e:
            return {'error': f'System error: {str(e)}'}
    
    def check_ports(self, ip: str, ports: List[int] = None) -> Dict[int, bool]:
        """Check common ports"""
        if ports is None:
            ports = [21, 22, 23, 25, 80, 443, 3306, 3389, 5432, 8080]
        
        results = {}
        for port in ports:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            try:
                # Use connect_ex for non-blocking result
                result = sock.connect_ex((ip, port))
                results[port] = result == 0
            except:
                results[port] = False
            finally:
                sock.close()
        
        return results
    
    def aggregate_data(self, ip: str, abuse_api_key: Optional[str] = None, show_ports: bool = False, show_ping: bool = False) -> Dict:
        """Aggregate data from multiple sources (Parallelized)"""
        aggregated: Dict[str, Any] = {'ip': ip, 'timestamp': datetime.now().isoformat()}
        
        max_workers = 5
        if show_ports: max_workers += 1
        if show_ping: max_workers += 1

        if RICH_AVAILABLE:
            with Progress(
                SpinnerColumn(spinner_name="dots"),
                TextColumn("[progress.description]{task.description}"),
                console=console
            ) as progress:
                progress.add_task("[bold yellow]Gathering intelligence...[/bold yellow]", total=None)
                
                with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
                    futures = {
                        'ip_api': executor.submit(self.get_ip_api_data, ip),
                        'ipinfo': executor.submit(self.get_ipinfo_data, ip),
                        'ipwhois': executor.submit(self.get_ipwhois_data, ip),
                        'reverse_dns': executor.submit(self.reverse_dns_lookup, ip),
                    }
                    
                    if abuse_api_key:
                        futures['abuse_ipdb'] = executor.submit(self.get_abuse_ipdb_data, ip, abuse_api_key)
                        
                    if show_ports:
                        futures['ports'] = executor.submit(self.check_ports, ip)

                    if show_ping:
                        futures['ping'] = executor.submit(self.ping_test, ip)
                    
                    for key, future in futures.items():
                        aggregated[key] = future.result()
        else:
            print("Gathering data from multiple sources...")
            aggregated['ip_api'] = self.get_ip_api_data(ip)
            aggregated['ipinfo'] = self.get_ipinfo_data(ip)
            aggregated['ipwhois'] = self.get_ipwhois_data(ip)
            aggregated['reverse_dns'] = self.reverse_dns_lookup(ip)
            
            if abuse_api_key:
                aggregated['abuse_ipdb'] = self.get_abuse_ipdb_data(ip, abuse_api_key)
            
            if show_ports:
                aggregated['ports'] = self.check_ports(ip)
            
            if show_ping:
                aggregated['ping'] = self.ping_test(ip)

        return aggregated
    
    def display_results(self, data: Dict):
        """Display results with rich formatting (Enhanced Hacker Look)"""
        if not RICH_AVAILABLE:
            self._display_results_plain(data)
            return
        
        ip = data.get('ip')
        
        # --- Layout setup for clean separation ---
        layout = Layout(name="root")
        layout.split_column(
            Layout(name="main_info", size=20),
            Layout(name="bottom")
        )
        layout["bottom"].split_row(
            Layout(name="security", size=45),
            Layout(name="diagnostics")
        )
        
        # Main Info Panel
        ip_api = data.get('ip_api', {})
        ipinfo = data.get('ipinfo', {})
        
        if ip_api.get('status') == 'success':
            info_text = f"""
[bold bright_white]TARGET IP:[/bold bright_white] [yellow]{ip}[/yellow]
[bold bright_white]Reverse DNS:[/bold bright_white] [dim]{data.get('reverse_dns', 'N/A')}[/dim]
[bold bright_white]Geolocation Type:[/bold bright_white] [dim]{ip_api.get('query', 'N/A')} ({ip_api.get('continent', 'N/A')})[/dim]

[bold #00ff00]>> LOCATION DATA[/bold #00ff00]
  [dim]Country:[/dim] {ip_api.get('country', 'N/A')} ([dim]{ip_api.get('countryCode', 'N/A')}[/dim])
  [dim]City/Region:[/dim] {ip_api.get('city', 'N/A')}, {ip_api.get('regionName', 'N/A')}
  [dim]Timezone:[/dim] [dim]{ip_api.get('timezone', 'N/A')}[/dim]
  [dim]Coordinates:[/dim] [dim]{ip_api.get('lat', 'N/A')}, {ip_api.get('lon', 'N/A')}[/dim]

[bold #00ffff]>> INFRASTRUCTURE[/bold #00ffff]
  [dim]ISP:[/dim] {ip_api.get('isp', 'N/A')}
  [dim]Organization:[/dim] {ip_api.get('org', 'N/A')}
  [dim]AS Number:[/dim] {ip_api.get('as', 'N/A')}
  [dim]Tags (Mobile/Proxy/Host):[/dim] [yellow]{ip_api.get('mobile', False)}[/yellow] / [yellow]{ip_api.get('proxy', False)}[/yellow] / [yellow]{ip_api.get('hosting', False)}[/yellow]
            """
            layout["main_info"].update(Panel(info_text, title="[bold bright_white]-- IP Intelligence Core --[/bold bright_white]", border_style="bright_cyan", box=box.HEAVY))
        
        # Security Analysis
        abuse_data = data.get('abuse_ipdb', {})
        if abuse_data and 'error' not in abuse_data:
            abuse_score = abuse_data.get('abuseConfidenceScore', 0)
            
            if abuse_score > 85:
                risk_level = "[bold white on red]HIGH RISK - BLOCKED 🚨[/bold white on red]"
                style = "red"
            elif abuse_score > 40:
                risk_level = "[bold yellow]MODERATE RISK ⚡[/bold yellow]"
                style = "yellow"
            else:
                risk_level = "[bold #00ff00]LOW RISK ✓[/bold #00ff00]"
                style = "#00ff00"
            
            security_text = f"""
{risk_level} 

[dim]Abuse Score:[/dim] [bold]{abuse_score}%[/bold]
[dim]Total Reports:[/dim] {abuse_data.get('totalReports', 0)}
[dim]Whitelisted:[/dim] {abuse_data.get('isWhitelisted', False)}
[dim]Last Reported:[/dim] [dim]{abuse_data.get('lastReportedAt', 'Never')}[/dim]
            """
            layout["security"].update(Panel(security_text, title="[bold red]-- Threat Assessment --[/bold red]", border_style=style, box=box.ROUNDED))
        elif 'error' in abuse_data:
             layout["security"].update(Panel(f"[dim]Security data not available:[/dim]\n[red]{abuse_data['error']}[/red]", title="[bold red]-- Threat Assessment --[/bold red]", border_style="dim", box=box.ROUNDED))
        
        # Diagnostics (Ports, Ping, and WHOIS)
        # --- FIX: Ensure content is always present ---
        diag_tree = Tree("[bold bright_magenta]>> System Diagnostics[/bold bright_magenta]", guide_style="dim")
        
        # 0. Always present: Time & Status
        now = datetime.fromisoformat(data['timestamp']).strftime("%H:%M:%S")
        diag_tree.add(f"[bold dim]STATUS:[/bold dim] [bold #00ff00]SCAN COMPLETE[/bold #00ff00] ([dim]{now}[/dim])")
        
        
        # 1. WHOIS Information (Enhanced Detail)
        whois_data = data.get('ipwhois', {})
        if whois_data and 'error' not in whois_data:
            whois_node = diag_tree.add("📜 [bold yellow]WHOIS Network Details[/bold yellow]")
            whois_node.add(f"[dim]ASN:[/dim] [bold]{whois_data.get('asn', 'N/A')}[/bold] - {whois_data.get('asn_org', 'N/A')}")
            whois_node.add(f"[dim]Owner:[/dim] {whois_data.get('org', 'N/A')}")
            whois_node.add(f"[dim]Contact Email:[/dim] [dim]{whois_data.get('asn_contact', 'N/A')}[/dim]")
            whois_node.add(f"[dim]Country:[/dim] {whois_data.get('asn_country', 'N/A')}")
            whois_node.add(f"[dim]Range:[/dim] [dim]{whois_data.get('range', 'N/A')}[/dim]")

        # 2. Port Scan Results
        ports = data.get('ports')
        if isinstance(ports, dict):
            open_ports = [str(p) for p, is_open in ports.items() if is_open]
            
            port_node = diag_tree.add(f"🔍 [bold #00ffff]Port Scan[/bold #00ffff] ([green]{len(open_ports)} OPEN[/green] / [red]{len(ports)-len(open_ports)} CLOSED[/red])")
            if open_ports:
                port_node.add(f"[green]Open Ports:[/green] [bold]{', '.join(open_ports)}[/bold]")
            else:
                 port_node.add(f"[dim]Result:[/dim] [yellow]No open common ports detected.[/yellow]")
        elif ports is None:
             diag_tree.add(f"🔍 [dim]Port Scan:[/dim] Not executed ([bold yellow]Use -p[/bold yellow])")


        # 3. Ping Test
        ping_results = data.get('ping')
        if ping_results:
            if 'error' not in ping_results:
                ping_node = diag_tree.add(f"📡 [bold #00ffff]Connectivity Test[/bold #00ffff]")
                ping_node.add(f"[dim]Avg Latency:[/dim] [yellow]{ping_results['avg']:.2f}ms[/yellow] ([dim]Min/Max: {ping_results['min']:.2f}/{ping_results['max']:.2f}ms[/dim])")
                ping_node.add(f"[dim]Packet Loss:[/dim] [red]{ping_results['lost']}[/red]/[dim]{ping_results['sent']}[/dim]")
            else:
                diag_tree.add(f"📡 [bold red]Connectivity Test Failed:[/bold red] {ping_results['error']}")
        elif ping_results is None:
             diag_tree.add(f"📡 [dim]Ping Test:[/dim] Not executed ([bold yellow]Use -t[/bold yellow])")


        layout["diagnostics"].update(Panel(diag_tree, title="[bold bright_magenta]-- Diagnostics & Extras --[/bold bright_magenta]", border_style="magenta", box=box.ROUNDED))
        
        console.print(layout)
    
    def _display_results_plain(self, data: Dict):
        """Display results in plain text format"""
        print("\n" + "="*60)
        print("IP INTELLIGENCE REPORT")
        print("="*60)
        
        ip_api = data.get('ip_api', {})
        if ip_api.get('status') == 'success':
            print(f"\nIP Address: {data.get('ip')}")
            print(f"Hostname: {data.get('reverse_dns', 'N/A')}")
            print(f"\nLOCATION")
            print(f"  Country: {ip_api.get('country')} ({ip_api.get('countryCode')})")
            print(f"  City: {ip_api.get('city')}")
            print(f"\nNETWORK")
            print(f"  ISP: {ip_api.get('isp')}")
            print(f"  Organization: {ip_api.get('org')}")
            print(f"  AS: {ip_api.get('as')}")

        abuse_data = data.get('abuse_ipdb', {})
        if abuse_data and 'error' not in abuse_data:
             print(f"\nSECURITY (AbuseIPDB)")
             print(f"  Confidence Score: {abuse_data.get('abuseConfidenceScore', 0)}%")
             
        whois_data = data.get('ipwhois', {})
        if whois_data and 'error' not in whois_data:
            print(f"\nWHOIS DATA")
            print(f"  ASN: {whois_data.get('asn')} - {whois_data.get('asn_org')}")
        
        ports = data.get('ports')
        if ports:
            print("\nPORT SCAN")
            for port, is_open in ports.items():
                status = "OPEN" if is_open else "CLOSED"
                print(f"  Port {port}: {status}")
        
        ping_results = data.get('ping')
        if ping_results and 'error' not in ping_results:
            print("\nCONNECTIVITY TEST")
            print(f"  Avg latency: {ping_results['avg']:.2f}ms")
            
        print("\n" + "="*60)
    
    def export_json(self, data: Dict, filename: str):
        """Export results to JSON"""
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"✓ Data exported to {filename}")
    
    def export_csv(self, data: Dict, filename: str):
        """Export results to CSV (Expanded fields)"""
        
        ip_api = data.get('ip_api', {})
        ipinfo = data.get('ipinfo', {})
        abuse_data = data.get('abuse_ipdb', {})
        
        output_data = {
            'IP': data.get('ip'),
            'Timestamp': data.get('timestamp'),
            'Hostname_ReverseDNS': data.get('reverse_dns'),
            'Country': ip_api.get('country'),
            'City': ip_api.get('city'),
            'ISP': ip_api.get('isp'),
            'Organization': ip_api.get('org'),
            'AS': ip_api.get('as'),
            'Latitude': ip_api.get('lat'),
            'Longitude': ip_api.get('lon'),
            'IPinfo_Hostname': ipinfo.get('hostname'),
            'Abuse_Score': abuse_data.get('abuseConfidenceScore', 'N/A') if 'error' not in abuse_data else 'API Error',
            'Abuse_Reports': abuse_data.get('totalReports', 'N/A') if 'error' not in abuse_data else 'API Error',
        }
        
        # Add Port Scan Data
        ports = data.get('ports', {})
        for port, is_open in ports.items():
            output_data[f'Port_{port}_Status'] = 'OPEN' if is_open else 'CLOSED'
            
        # Add Ping Data
        ping_results = data.get('ping', {})
        if 'error' not in ping_results:
            output_data['Ping_Avg_ms'] = f"{ping_results['avg']:.2f}"
            output_data['Ping_Min_ms'] = f"{ping_results['min']:.2f}"
            output_data['Ping_Max_ms'] = f"{ping_results['max']:.2f}"
        
        
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=output_data.keys())
            writer.writeheader()
            writer.writerow(output_data)
        
        print(f"✓ Data exported to {filename}")


def main():
    parser = argparse.ArgumentParser(
        description='Ultimate IP Lookup Tool - Comprehensive IP Intelligence',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument('ip', nargs='?', help='IP address to lookup (leave empty for your public IP)')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')
    parser.add_argument('-p', '--ports', action='store_true', help='Scan common ports')
    parser.add_argument('-t', '--ping', action='store_true', help='Perform system ping test')
    parser.add_argument('-a', '--abuse-key', help='AbuseIPDB API key for security analysis')
    parser.add_argument('-e', '--export', choices=['json', 'csv'], help='Export format')
    parser.add_argument('-o', '--output', help='Output filename')
    parser.add_argument('--timeout', type=int, default=10, help='Request timeout in seconds')
    parser.add_argument('--no-banner', action='store_true', help='Hide banner')
    
    args = parser.parse_args()
    
    # Initialize lookup tool
    lookup = IPLookup(verbose=args.verbose, timeout=args.timeout)
    
    if not args.no_banner:
        lookup.print_banner()
    
    # --- IP Detection ---
    if args.ip:
        ip = args.ip
        if RICH_AVAILABLE:
            console.print(f"\n[bold bright_white]TARGET ACQUIRED:[/bold bright_white] [bold yellow]{ip}[/bold yellow]\n")
        else:
            print(f"\nAnalyzing IP: {ip}\n")
    else:
        # Detect public IP
        if RICH_AVAILABLE:
            with Progress(SpinnerColumn(spinner_name="point"), TextColumn("[bold bright_white]DETECTING YOUR PUBLIC IP...[/bold bright_white]"), console=console) as progress:
                progress.add_task("", total=None)
                ip = lookup.get_public_ip()
        else:
            print("Detecting your public IP...")
            ip = lookup.get_public_ip()
        
        if not ip:
            print("❌ Failed to detect public IP address")
            sys.exit(1)
        
        if RICH_AVAILABLE:
            console.print(f"\n[bold #00ff00]✓ PUBLIC IP DETECTED:[/bold #00ff00] [bold yellow]{ip}[/bold yellow]\n")
        else:
            print(f"\n✓ Your Public IP: {ip}\n")
    
    # --- Gather Data (Parallelized) ---
    data = lookup.aggregate_data(
        ip, 
        args.abuse_key,
        show_ports=args.ports,
        show_ping=args.ping
    )
    
    # --- Display Results ---
    lookup.display_results(data)
    
    # --- Export if requested ---
    if args.export:
        output_file = args.output or f"ip_lookup_{ip.replace('.', '_')}_{int(time.time())}.{args.export}"
        if args.export == 'json':
            lookup.export_json(data, output_file)
        elif args.export == 'csv':
            lookup.export_csv(data, output_file)
    
    if RICH_AVAILABLE:
        console.print("\n[dim green]PROCESS COMPLETE. AWAITING NEXT COMMAND.[/dim green]")


if __name__ == "__main__":
    # Add exception handling for root/admin privilege issues (common for ping)
    try:
        main()
    except PermissionError:
        if RICH_AVAILABLE:
            console.print("\n[bold white on red]FATAL ERROR: PERMISSION DENIED.[/bold white on red]", file=sys.stderr)
            console.print("The system ping test requires [bold yellow]elevated privileges[/bold yellow] on this OS.", file=sys.stderr)
            console.print("Try running the script with [bold yellow]'sudo python iplookup.py'[/bold yellow] if you use the -t/--ping flag.", file=sys.stderr)
        else:
            print("\nFATAL ERROR: Permission Denied. Ping test requires elevated privileges (sudo).", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        if RICH_AVAILABLE:
            console.print(f"\n[bold red]CRITICAL ERROR:[/bold red] {e}", file=sys.stderr)
        else:
            print(f"\nCRITICAL ERROR: {e}", file=sys.stderr)
        sys.exit(1)