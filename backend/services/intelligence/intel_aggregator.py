"""
ThreatGuardian AI - Threat Intelligence Aggregator
Fetches and consolidates IOCs from multiple sources
"""

import requests
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from concurrent.futures import ThreadPoolExecutor, as_completed
import asyncio
import aiohttp

logger = logging.getLogger(__name__)


class ThreatIntelligenceAggregator:
    """
    Aggregates threat intelligence from multiple sources:
    - MITRE ATT&CK
    - MalwareBazaar
    - PhishTank
    - AlienVault OTX (optional)
    - MISP (optional)
    """
    
    def __init__(self, config: Dict):
        self.config = config
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'ThreatGuardian-AI/1.0'
        })
        
    async def fetch_all_feeds(self) -> Dict[str, List[Dict]]:
        """
        Fetch IOCs from all enabled feeds concurrently
        
        Returns dict with source names as keys and IOC lists as values
        """
        results = {
            'mitre': [],
            'malwarebazaar': [],
            'phishtank': [],
            'otx': [],
            'misp': [],
            'errors': []
        }
        
        # Create async tasks for each feed
        async with aiohttp.ClientSession() as session:
            tasks = []
            
            if self.config.get('enable_mitre', True):
                tasks.append(self.fetch_mitre_iocs())
            
            if self.config.get('enable_malwarebazaar', True):
                tasks.append(self.fetch_malwarebazaar_iocs())
            
            if self.config.get('enable_phishtank', True):
                tasks.append(self.fetch_phishtank_iocs(session))
            
            if self.config.get('enable_otx') and self.config.get('otx_api_key'):
                tasks.append(self.fetch_otx_iocs(session))
            
            if self.config.get('enable_misp') and self.config.get('misp_url'):
                tasks.append(self.fetch_misp_iocs())
            
            # Execute all tasks concurrently
            completed = await asyncio.gather(*tasks, return_exceptions=True)
            
            # Process results
            for source, task_result in zip(results.keys(), completed):
                if isinstance(task_result, Exception):
                    logger.error(f"Error fetching {source}: {task_result}")
                    results['errors'].append({
                        'source': source,
                        'error': str(task_result)
                    })
                elif isinstance(task_result, list):
                    results[source] = task_result
        
        # Log summary
        total_iocs = sum(len(iocs) for source, iocs in results.items() if source != 'errors')
        logger.info(f"✓ Fetched {total_iocs} IOCs from {len(tasks)} sources")
        
        return results
    
    async def fetch_mitre_iocs(self) -> List[Dict]:
        """Fetch IOCs from MITRE ATT&CK framework"""
        try:
            url = "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
            
            response = await asyncio.to_thread(self.session.get, url, timeout=30)
            response.raise_for_status()
            
            data = response.json()
            iocs = []
            
            # Extract malware and tools
            for obj in data.get('objects', []):
                if obj.get('type') in ['malware', 'tool']:
                    # Extract basic info
                    name = obj.get('name', '')
                    description = obj.get('description', '')
                    
                    # Get MITRE techniques
                    techniques = []
                    for ref in obj.get('external_references', []):
                        if ref.get('source_name') == 'mitre-attack':
                            techniques.append(ref.get('external_id'))
                    
                    # Create IOC entry
                    if name:
                        iocs.append({
                            'type': 'process',
                            'value': name.lower() + '.exe',
                            'source': 'MITRE ATT&CK',
                            'threat_name': name,
                            'description': description[:500],  # Truncate long descriptions
                            'mitre_techniques': techniques,
                            'confidence': 80,
                            'severity': 'high',
                            'tags': ['mitre', 'apt']
                        })
                    
                    # Add aliases
                    for alias in obj.get('x_mitre_aliases', []):
                        if alias and alias != name:
                            iocs.append({
                                'type': 'process',
                                'value': alias.lower() + '.exe',
                                'source': 'MITRE ATT&CK',
                                'threat_name': name,
                                'description': f"Alias of {name}",
                                'mitre_techniques': techniques,
                                'confidence': 70,
                                'severity': 'high',
                                'tags': ['mitre', 'apt', 'alias']
                            })
            
            logger.info(f"✓ MITRE: Fetched {len(iocs)} IOCs")
            return iocs
            
        except Exception as e:
            logger.error(f"Error fetching MITRE IOCs: {e}")
            return []
    
    async def fetch_malwarebazaar_iocs(self) -> List[Dict]:
        """Fetch IOCs from MalwareBazaar (abuse.ch)"""
        try:
            url = "https://mb-api.abuse.ch/api/v1/"
            data = {
                'query': 'get_recent',
                'selector': 'time',
                'limit': 100
            }
            
            response = await asyncio.to_thread(
                self.session.post,
                url,
                data=data,
                timeout=30
            )
            response.raise_for_status()
            
            result = response.json()
            iocs = []
            
            if result.get('query_status') == 'ok':
                for entry in result.get('data', []):
                    # File name IOC
                    if entry.get('file_name'):
                        iocs.append({
                            'type': 'process',
                            'value': entry['file_name'].lower(),
                            'source': 'MalwareBazaar',
                            'threat_name': entry.get('signature', 'Unknown'),
                            'description': f"Malware sample: {entry.get('file_type', 'Unknown type')}",
                            'hash_sha256': entry.get('sha256_hash'),
                            'hash_md5': entry.get('md5_hash'),
                            'confidence': 90,
                            'severity': 'critical',
                            'tags': entry.get('tags', [])
                        })
                    
                    # Hash IOCs
                    if entry.get('sha256_hash'):
                        iocs.append({
                            'type': 'hash',
                            'value': entry['sha256_hash'],
                            'source': 'MalwareBazaar',
                            'threat_name': entry.get('signature', 'Unknown'),
                            'confidence': 95,
                            'severity': 'critical',
                            'tags': entry.get('tags', [])
                        })
            
            logger.info(f"✓ MalwareBazaar: Fetched {len(iocs)} IOCs")
            return iocs
            
        except Exception as e:
            logger.error(f"Error fetching MalwareBazaar IOCs: {e}")
            return []
    
    async def fetch_phishtank_iocs(self, session: aiohttp.ClientSession) -> List[Dict]:
        """Fetch IOCs from PhishTank"""
        try:
            url = "https://data.phishtank.com/data/online-valid.json"
            
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=60)) as response:
                response.raise_for_status()
                data = await response.json()
            
            iocs = []
            for entry in data[:1000]:  # Limit to first 1000 entries
                # IP address IOC
                if entry.get('ip_address'):
                    iocs.append({
                        'type': 'ip',
                        'value': entry['ip_address'],
                        'source': 'PhishTank',
                        'threat_name': 'Phishing Infrastructure',
                        'description': f"Phishing URL: {entry.get('url', 'N/A')[:100]}",
                        'confidence': 85,
                        'severity': 'high',
                        'tags': ['phishing', 'social_engineering']
                    })
                
                # Domain IOC (extract from URL)
                if entry.get('url'):
                    try:
                        from urllib.parse import urlparse
                        domain = urlparse(entry['url']).netloc
                        if domain:
                            iocs.append({
                                'type': 'domain',
                                'value': domain.lower(),
                                'source': 'PhishTank',
                                'threat_name': 'Phishing Domain',
                                'confidence': 85,
                                'severity': 'high',
                                'tags': ['phishing', 'social_engineering']
                            })
                    except:
                        pass
            
            logger.info(f"✓ PhishTank: Fetched {len(iocs)} IOCs")
            return iocs
            
        except Exception as e:
            logger.error(f"Error fetching PhishTank IOCs: {e}")
            return []
    
    async def fetch_otx_iocs(self, session: aiohttp.ClientSession) -> List[Dict]:
        """Fetch IOCs from AlienVault OTX"""
        try:
            api_key = self.config.get('otx_api_key')
            if not api_key:
                return []
            
            base_url = "https://otx.alienvault.com/api/v1"
            headers = {"X-OTX-API-KEY": api_key}
            
            # Get recent pulses
            time_frame = datetime.now() - timedelta(days=7)
            time_str = time_frame.strftime("%Y-%m-%d")
            
            url = f"{base_url}/pulses/subscribed?modified_since={time_str}"
            
            async with session.get(url, headers=headers, timeout=aiohttp.ClientTimeout(total=30)) as response:
                response.raise_for_status()
                data = await response.json()
            
            iocs = []
            for pulse in data.get('results', []):
                pulse_name = pulse.get('name', 'Unknown')
                
                for indicator in pulse.get('indicators', []):
                    ioc_type = indicator.get('type', '').lower()
                    ioc_value = indicator.get('indicator', '')
                    
                    # Map OTX types to our types
                    type_mapping = {
                        'ipv4': 'ip',
                        'ipv6': 'ip',
                        'domain': 'domain',
                        'hostname': 'domain',
                        'filehash-sha256': 'hash',
                        'filehash-md5': 'hash',
                        'url': 'url'
                    }
                    
                    mapped_type = type_mapping.get(ioc_type, 'unknown')
                    
                    if mapped_type != 'unknown' and ioc_value:
                        iocs.append({
                            'type': mapped_type,
                            'value': ioc_value.lower(),
                            'source': 'AlienVault OTX',
                            'threat_name': pulse_name,
                            'description': pulse.get('description', '')[:500],
                            'confidence': 75,
                            'severity': 'medium',
                            'tags': pulse.get('tags', [])
                        })
            
            logger.info(f"✓ AlienVault OTX: Fetched {len(iocs)} IOCs")
            return iocs
            
        except Exception as e:
            logger.error(f"Error fetching OTX IOCs: {e}")
            return []
    
    async def fetch_misp_iocs(self) -> List[Dict]:
        """Fetch IOCs from MISP instance"""
        try:
            misp_url = self.config.get('misp_url')
            misp_key = self.config.get('misp_api_key')
            
            if not misp_url or not misp_key:
                return []
            
            headers = {
                'Authorization': misp_key,
                'Accept': 'application/json',
                'Content-Type': 'application/json'
            }
            
            # Get recent events
            events_url = f"{misp_url}/events/index"
            params = {'limit': 50, 'published': 1}
            
            response = await asyncio.to_thread(
                self.session.post,
                events_url,
                headers=headers,
                json=params,
                timeout=30
            )
            response.raise_for_status()
            
            events = response.json()
            iocs = []
            
            # Process each event
            for event in events:
                event_id = event.get('Event', {}).get('id')
                if not event_id:
                    continue
                
                # Get attributes for this event
                attr_url = f"{misp_url}/attributes/restSearch"
                attr_params = {
                    'eventid': event_id,
                    'type': ['filename', 'md5', 'sha256', 'ip-src', 'ip-dst', 'domain']
                }
                
                try:
                    attr_response = await asyncio.to_thread(
                        self.session.post,
                        attr_url,
                        headers=headers,
                        json=attr_params,
                        timeout=20
                    )
                    attr_response.raise_for_status()
                    
                    attributes = attr_response.json().get('response', {}).get('Attribute', [])
                    
                    for attr in attributes:
                        attr_type = attr.get('type', '')
                        attr_value = attr.get('value', '')
                        
                        # Map MISP types
                        if attr_type == 'filename':
                            ioc_type = 'process'
                        elif attr_type in ['ip-src', 'ip-dst']:
                            ioc_type = 'ip'
                        elif attr_type in ['md5', 'sha256']:
                            ioc_type = 'hash'
                        elif attr_type == 'domain':
                            ioc_type = 'domain'
                        else:
                            continue
                        
                        if attr_value:
                            iocs.append({
                                'type': ioc_type,
                                'value': attr_value.lower(),
                                'source': 'MISP',
                                'threat_name': event.get('Event', {}).get('info', 'Unknown'),
                                'confidence': 80,
                                'severity': 'high',
                                'tags': ['misp']
                            })
                except:
                    continue
            
            logger.info(f"✓ MISP: Fetched {len(iocs)} IOCs")
            return iocs
            
        except Exception as e:
            logger.error(f"Error fetching MISP IOCs: {e}")
            return []
    
    def deduplicate_iocs(self, iocs: List[Dict]) -> List[Dict]:
        """Remove duplicate IOCs, keeping the one with highest confidence"""
        seen = {}
        
        for ioc in iocs:
            key = (ioc['type'], ioc['value'])
            
            if key not in seen or ioc.get('confidence', 0) > seen[key].get('confidence', 0):
                seen[key] = ioc
        
        return list(seen.values())


# Example usage
if __name__ == "__main__":
    config = {
        'enable_mitre': True,
        'enable_malwarebazaar': True,
        'enable_phishtank': True,
        'enable_otx': False,
        'enable_misp': False
    }
    
    aggregator = ThreatIntelligenceAggregator(config)
    
    # Fetch IOCs
    asyncio.run(aggregator.fetch_all_feeds())