"""
Plugin de Scanner de SSRF (Server-Side Request Forgery)
Detecta vulnerabilidades de SSRF tentando acessar localhost e redes internas.
"""

import requests
from typing import List, Dict, Any, Optional, Tuple

from core.parameterized_vulnerability_plugin import ParameterizedVulnerabilityPlugin
from core.models import Vulnerability


class SSRFScannerPlugin(ParameterizedVulnerabilityPlugin):
    """
    Scanner de SSRF (Server-Side Request Forgery).
    """

    SSRF_INDICATORS = [
        ("169.254.169.254", ["ami-id", "instance-id", "local-hostname", "public-ipv4", "security-credentials"]),  # AWS
        ("metadata.google.internal", ["computeEngine", "Metadata-Flavor", "project-id", "serviceAccounts"]),      # GCP
        ("169.254.169.254/metadata/instance", ["Microsoft.Compute", "subscriptionId", "vmId"]),                   # Azure
        ("127.0.0.1:6379", ["redis_version", "+PONG", "-ERR unknown command"]),                                   # Redis
        ("127.0.0.1:27017", ["It looks like you are trying to access", "MongoDB"]),                               # MongoDB
        ("127.0.0.1:9200", ["cluster_uuid", "You Know, for Search", "tagline"]),                                  # Elasticsearch
        ("127.0.0.1:11211", ["STAT pid", "STAT uptime", "STAT version"]),                                         # Memcached
    ]

    def get_default_payloads(self) -> List[str]:
        return [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/instance/?recursive=true",
            "http://169.254.169.254/metadata/instance?api-version=2021-02-01",
            "http://127.0.0.1:6379",
            "http://127.0.0.1:27017",
            "http://127.0.0.1:9200",
            "http://127.0.0.1:11211",
        ]

    def evaluate_hit(
        self, response: requests.Response, payload: Any, injection_point: Dict[str, Any]
    ) -> Tuple[bool, Optional[str]]:
        payload_lower = str(payload).lower()
        body_lower = (response.text or "").lower()

        for target_host, indicators in self.SSRF_INDICATORS:
            if target_host in payload_lower:
                for indicator in indicators:
                    ind_lower = indicator.lower()
                    # Ignora indicador que já aparece no próprio payload (evita falso positivo por reflexão)
                    if ind_lower in payload_lower:
                        continue
                    if ind_lower in body_lower:
                        return True, indicator

        return False, None

    def build_vulnerability(
        self,
        request_node: Dict[str, Any],
        injection_point: Dict[str, Any],
        payload: Any,
        response: requests.Response,
        indicator: str,
    ) -> Vulnerability:
        param_name = injection_point.get("parameter_name")
        return Vulnerability(
            name="SSRF (Server-Side Request Forgery)",
            severity="High" if "Localhost" in str(indicator) else "Critical",
            description=f"Possível SSRF no parâmetro '{param_name}'.",
            url=request_node.get("url"),
            evidence=f"Payload: {payload}\nIndicator: {indicator}",
            cve="CWE-918",
            plugin_source=self.name,
        )
