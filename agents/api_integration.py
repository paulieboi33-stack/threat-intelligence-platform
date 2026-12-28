#!/usr/bin/env python3
"""
API Integration Layer - Threat Intelligence Feeds
======================
Connect to official threat data sources: NVD CVE API 2.0 and CISA KEV.
"""

import requests
import json
from datetime import datetime
from rich.console import Console
from rich.table import Table

import settings

console = Console()

class ThreatAPI:
    """Threat intelligence API client"""
    
    def __init__(self):
        self.base_urls = {
            'nvd': settings.NVD_API_URL,
            'cisa_kev': settings.CISA_KEV_URL,
        }
        self.api_key = settings.NVD_API_KEY  # optional, raises NVD rate limits
    
    def fetch_nvd_threats(self, cve_id=None, limit=100):
        """Fetch CVE data from NVD API"""
        console.print("[yellow]📥 Fetching from NVD CVE API...[/yellow]")
        
        try:
            url = self.base_urls['nvd']
            
            from datetime import timedelta
            thirty_days_ago = (datetime.now() - timedelta(days=30)).strftime('%Y-%m-%dT00:00:00.000')
            now_str = datetime.now().strftime('%Y-%m-%dT23:59:59.999')
            params = {
                'resultsPerPage': min(limit, 100),
                'startIndex': 0,
                'pubStartDate': thirty_days_ago,
                'pubEndDate': now_str,
            }
            if cve_id:
                params['cveId'] = cve_id
            if self.api_key:
                params['apiKey'] = self.api_key
            
            response = requests.get(url, params=params, timeout=settings.HTTP_TIMEOUT)
            
            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get('vulnerabilities', [])
                
                # Extract CVE data
                threats = []
                for vuln in vulnerabilities[:limit]:
                    cve_data = vuln.get('cve', {})
                    if not cve_data or 'id' not in cve_data:
                        continue
                    
                    # Get description - NVD API v2.0 structure
                    descriptions = cve_data.get('descriptions', [])
                    description_text = ''
                    for desc in descriptions:
                        if desc.get('lang') == 'en':
                            description_text = desc.get('value', '')
                            break
                    if not description_text and descriptions:
                        description_text = descriptions[0].get('value', '')

                    # Get metrics (CVSS score) - NVD API v2.0 structure
                    metrics = cve_data.get('metrics', {})
                    cvss_score = 5.0  # Default
                    try:
                        if 'cvssMetricV31' in metrics:
                            cvss_score = float(metrics['cvssMetricV31'][0]['cvssData']['baseScore'])
                        elif 'cvssMetricV30' in metrics:
                            cvss_score = float(metrics['cvssMetricV30'][0]['cvssData']['baseScore'])
                        elif 'cvssMetricV2' in metrics:
                            cvss_score = float(metrics['cvssMetricV2'][0]['cvssData']['baseScore'])
                    except (KeyError, IndexError, TypeError):
                        pass
                    
                    # Determine severity
                    severity = self._calculate_severity(cvss_score)
                    
                    # Build title from description if no shortName
                    raw_title = cve_data.get('shortName', '')
                    if not raw_title or raw_title == 'Unknown':
                        raw_title = description_text[:80] if description_text else cve_data.get('id', 'Unknown')

                    threat = {
                        'id': f"SCOUT-{len(threats)+1:04d}",
                        'source': 'NVD',
                        'cve_id': cve_data.get('id'),
                        'title': raw_title,
                        'description': description_text[:200] + '...' if len(description_text) > 200 else description_text,
                        'cvss_score': cvss_score,
                        'published': cve_data.get('published'),
                        'modified': cve_data.get('lastModified'),
                        'severity': severity,
                        'exploit_available': cve_data.get('exploitAvailable', False),
                        'references': cve_data.get('references', [])[:5]  # Limit refs
                    }
                    threats.append(threat)
                
                console.print(f"[green]✓ Retrieved {len(threats)} CVEs from NVD[/green]")
                
                # Show sample
                if threats:
                    self._display_threat_summary(threats[:3])
                
                return threats
                
            else:
                console.print(f"[red]✗ NVD API error: {response.status_code} - {response.text[:100]}[/red]")
                return []
                
        except Exception as e:
            console.print(f"[red]✗ Error fetching NVD data: {str(e)}[/red]")
            return []
    
    def fetch_cisa_kev(self, limit=20):
        """Fetch CISA Known Exploited Vulnerabilities (live JSON feed)"""
        console.print("[yellow]📥 Checking CISA Known Exploited Vulnerabilities...[/yellow]")
        
        try:
            url = self.base_urls['cisa_kev']
            response = requests.get(url, timeout=settings.HTTP_TIMEOUT)
            
            if response.status_code == 200:
                data = response.json()
                # Newest additions first, so a small limit shows recent exploits
                vulns = sorted(data.get('vulnerabilities', []),
                               key=lambda v: v.get('dateAdded', ''), reverse=True)[:limit]
                
                threats = []
                for v in vulns:
                    threat = {
                        'id': v.get('cveID', f'CISA-{len(threats)+1:04d}'),
                        'source': 'CISA KEV',
                        'cve_id': v.get('cveID', 'Unknown'),
                        'title': v.get('vulnerabilityName', 'Unknown'),
                        'description': v.get('shortDescription', ''),
                        'cvss_score': 9.0,  # KEV = actively exploited = critical
                        'severity': 'Critical',
                        'exploit_available': True,
                        'known_exploit': True,
                        'kev_date': v.get('dateAdded', ''),
                        'vendor': v.get('vendorProject', ''),
                        'product': v.get('product', ''),
                        'due_date': v.get('dueDate', ''),
                    }
                    threats.append(threat)
                
                total = len(data.get('vulnerabilities', []))
                console.print(f"[green]✓ Retrieved {len(threats)} CISA KEV threats (of {total} total in catalog)[/green]")
                self._display_threat_summary(threats[:3])
                return threats
            else:
                console.print(f"[red]✗ CISA KEV error: {response.status_code}[/red]")
                return []
                
        except Exception as e:
            console.print(f"[red]✗ Error fetching CISA KEV: {str(e)}[/red]")
            return []
    
    def _calculate_severity(self, cvss_score):
        """Calculate severity from CVSS score"""
        if cvss_score >= 9.0:
            return "Critical"
        elif cvss_score >= 7.0:
            return "High"
        elif cvss_score >= 4.0:
            return "Medium"
        else:
            return "Low"
    
    def _display_threat_summary(self, threats):
        """Display sample of threats in table"""
        if not threats:
            return
        
        table = Table(title="📦 Sample Threats Retrieved")
        table.add_column("CVE ID", style="cyan")
        table.add_column("Severity")
        table.add_column("CVSS Score")
        table.add_column("Title (Truncated)")
        
        for threat in threats[:5]:
            title = threat.get('title', 'Unknown')[:50] + "..." if len(threat.get('title', '')) > 50 else threat.get('title', 'Unknown')
            table.add_row(
                threat.get('cve_id', 'Unknown'),
                threat.get('severity', 'Unknown'),
                str(threat.get('cvss_score', 'N/A')),
                title
            )
        
        console.print(table)
    
    def combine_all_threats(self):
        """Combine threats from all sources"""
        console.print("\n[yellow]🔗 Combining threats from all sources...[/yellow]")
        
        all_threats = []
        
        # Fetch from NVD
        nvd_threats = self.fetch_nvd_threats(limit=20)
        all_threats.extend(nvd_threats)
        
        # Fetch from CISA KEV
        cev_threats = self.fetch_cisa_kev()
        all_threats.extend(cev_threats)
        
        console.print(f"[green]✓ Total threats collected: {len(all_threats)}[/green]")
        
        return all_threats

if __name__ == "__main__":
    console.print("[yellow]🌐 Threat Intelligence API Integration Test[/yellow]")
    
    api = ThreatAPI()
    
    # Test each API
    threats = api.combine_all_threats()
    
    console.print("\n[blue]📊 Integration Complete[/blue]")
    console.print(f"Total threats from all sources: {len(threats)}")
