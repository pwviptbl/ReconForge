from __future__ import annotations

from typing import Any, Dict, List, Optional


PROFILE_DEFINITIONS: Dict[str, Dict[str, Any]] = {
    "web-map": {
        "description": "Mapeamento gentil de rotas, formulários e parâmetros web.",
        "required_plugins": ["WebFlowMapperPlugin"],
        "recon_plugins": [
            "PortScannerPlugin",
            "WhatWebScannerPlugin",
            "TechnologyDetectorPlugin",
            "FirewallDetectorPlugin",
            "GauCollectorPlugin",
            "KatanaCrawlerPlugin",
            "DirectoryScannerPlugin",
            "WebFlowMapperPlugin",
        ],
        "detect_plugins": ["PassiveScannerPlugin"],
        "classic_plugins": [
            "PortScannerPlugin",
            "WhatWebScannerPlugin",
            "TechnologyDetectorPlugin",
            "FirewallDetectorPlugin",
            "GauCollectorPlugin",
            "KatanaCrawlerPlugin",
            "DirectoryScannerPlugin",
            "WebFlowMapperPlugin",
            "HeaderAnalyzerPlugin",
            "PassiveScannerPlugin",
        ],
    },
    "web-test": {
        "description": "Mapeamento web seguido dos scanners HTTP request-based.",
        "required_plugins": ["WebFlowMapperPlugin"],
        "recon_plugins": [
            "PortScannerPlugin",
            "WhatWebScannerPlugin",
            "TechnologyDetectorPlugin",
            "FirewallDetectorPlugin",
            "GauCollectorPlugin",
            "KatanaCrawlerPlugin",
            "DirectoryScannerPlugin",
            "WebFlowMapperPlugin",
        ],
        "detect_plugins": [
            "XSSScannerPlugin",
            "LFIScannerPlugin",
            "SSRFScannerPlugin",
            "IDORScannerPlugin",
            "HeaderInjectionScannerPlugin",
            "OpenRedirectScannerPlugin",
            "SSTIScannerPlugin",
            "SqliScannerPlugin",
            "CsrfScannerPlugin",
            "SecretsScannerPlugin",
            "CorsScannerPlugin",
            "WordPressScannerPlugin",
            "HeaderAnalyzerPlugin",
            "NucleiScannerPlugin",
            "PassiveScannerPlugin",
        ],
        "classic_plugins": [
            "PortScannerPlugin",
            "WhatWebScannerPlugin",
            "TechnologyDetectorPlugin",
            "FirewallDetectorPlugin",
            "GauCollectorPlugin",
            "KatanaCrawlerPlugin",
            "DirectoryScannerPlugin",
            "WebFlowMapperPlugin",
            "XSSScannerPlugin",
            "LFIScannerPlugin",
            "SSRFScannerPlugin",
            "IDORScannerPlugin",
            "HeaderInjectionScannerPlugin",
            "OpenRedirectScannerPlugin",
            "SSTIScannerPlugin",
            "SqliScannerPlugin",
            "CsrfScannerPlugin",
            "SecretsScannerPlugin",
            "CorsScannerPlugin",
            "WordPressScannerPlugin",
            "HeaderAnalyzerPlugin",
            "NucleiScannerPlugin",
            "PassiveScannerPlugin",
        ],
    },
    "full": {
        "description": "Execução completa: todo o reconhecimento de infraestrutura e web seguido por todos os detectores de vulnerabilidades.",
        "required_plugins": [],
        "recon_plugins": [
            "PortScannerPlugin",
            "DNSResolverPlugin",
            "SubfinderPlugin",
            "NetworkMapperPlugin",
            "FirewallDetectorPlugin",
            "WhatWebScannerPlugin",
            "TechnologyDetectorPlugin",
            "TrafficAnalyzerPlugin",
            "GauCollectorPlugin",
            "KatanaCrawlerPlugin",
            "DirectoryScannerPlugin",
            "WebFlowMapperPlugin",
            "PortExposureAudit",
            "SSHPolicyCheck",
            "NmapScannerPlugin",
        ],
        "detect_plugins": [
            "SSLAnalyzerPlugin",
            "HeaderAnalyzerPlugin",
            "PassiveScannerPlugin",
            "XSSScannerPlugin",
            "LFIScannerPlugin",
            "SSRFScannerPlugin",
            "IDORScannerPlugin",
            "HeaderInjectionScannerPlugin",
            "OpenRedirectScannerPlugin",
            "SSTIScannerPlugin",
            "SqliScannerPlugin",
            "CsrfScannerPlugin",
            "SecretsScannerPlugin",
            "CorsScannerPlugin",
            "WordPressScannerPlugin",
            "NucleiScannerPlugin",
        ],
        "classic_plugins": [
            "PortScannerPlugin",
            "DNSResolverPlugin",
            "SubfinderPlugin",
            "NetworkMapperPlugin",
            "FirewallDetectorPlugin",
            "WhatWebScannerPlugin",
            "TechnologyDetectorPlugin",
            "TrafficAnalyzerPlugin",
            "GauCollectorPlugin",
            "KatanaCrawlerPlugin",
            "DirectoryScannerPlugin",
            "WebFlowMapperPlugin",
            "PortExposureAudit",
            "SSHPolicyCheck",
            "NmapScannerPlugin",
            "SSLAnalyzerPlugin",
            "HeaderAnalyzerPlugin",
            "PassiveScannerPlugin",
            "XSSScannerPlugin",
            "LFIScannerPlugin",
            "SSRFScannerPlugin",
            "IDORScannerPlugin",
            "HeaderInjectionScannerPlugin",
            "OpenRedirectScannerPlugin",
            "SSTIScannerPlugin",
            "SqliScannerPlugin",
            "CsrfScannerPlugin",
            "SecretsScannerPlugin",
            "CorsScannerPlugin",
            "WordPressScannerPlugin",
            "NucleiScannerPlugin",
        ],
    },
    "infra": {
        "description": "Mapeamento de portas, serviços, SSL e exposição de infraestrutura.",
        "required_plugins": [],
        "recon_plugins": [
            "PortScannerPlugin",
            "NmapScannerPlugin",
            "DNSResolverPlugin",
            "SubfinderPlugin",
            "NetworkMapperPlugin",
            "FirewallDetectorPlugin",
            "TrafficAnalyzerPlugin",
            "PortExposureAudit",
            "SSHPolicyCheck",
        ],
        "detect_plugins": [
            "SSLAnalyzerPlugin",
            "NucleiScannerPlugin",
        ],
        "classic_plugins": [
            "PortScannerPlugin",
            "NmapScannerPlugin",
            "DNSResolverPlugin",
            "SubfinderPlugin",
            "NetworkMapperPlugin",
            "FirewallDetectorPlugin",
            "TrafficAnalyzerPlugin",
            "PortExposureAudit",
            "SSHPolicyCheck",
            "SSLAnalyzerPlugin",
            "NucleiScannerPlugin",
        ],
    },
    "infra-fast": {
        "description": "Verificação semanal rápida de infraestrutura/exposição por ambiente (WAF, SSL/TLS, headers e Nuclei filtrado por CVEs/exposições).",
        "required_plugins": [],
        "recon_plugins": [
            "FirewallDetectorPlugin",
        ],
        "detect_plugins": [
            "SSLAnalyzerPlugin",
            "HeaderAnalyzerPlugin",
            "NucleiScannerPlugin",
        ],
        "classic_plugins": [
            "FirewallDetectorPlugin",
            "SSLAnalyzerPlugin",
            "HeaderAnalyzerPlugin",
            "NucleiScannerPlugin",
        ],
        "env_defaults": {
            "RECONFORGE_NUCLEI_SEVERITY": "critical,high",
            "RECONFORGE_NUCLEI_TAGS": "cve,exposure,exposures,misconfig,config,backup,disclosure,logs,debug,panel,login,ssl,tls,php,apache,nginx,iis,tomcat,takeover,token,keys,default-page",
            "RECONFORGE_NUCLEI_ETAGS": "dos,fuzz,fuzzing,intrusive,bruteforce,brute-force,default-login,headless,osint",
            "RECONFORGE_NUCLEI_NO_INTERACTSH": "1",
        },
    },
}


def get_profile(name: str) -> Optional[Dict[str, Any]]:
    return PROFILE_DEFINITIONS.get(name)


def list_profiles() -> List[Dict[str, Any]]:
    return [
        {"name": name, **definition}
        for name, definition in PROFILE_DEFINITIONS.items()
    ]


def profile_choices() -> List[str]:
    return sorted(PROFILE_DEFINITIONS.keys())


def resolve_profile_plugins(
    profile_name: str,
    available_plugins: List[str],
) -> Dict[str, Any]:
    profile = get_profile(profile_name)
    if not profile:
        raise ValueError(f"perfil desconhecido: {profile_name}")

    available = set(available_plugins)

    def _pick(names: List[str]) -> List[str]:
        return [name for name in names if name in available]

    required = list(profile.get("required_plugins", []))
    missing_required = [name for name in required if name not in available]

    return {
        "name": profile_name,
        "description": profile.get("description", ""),
        "required_plugins": required,
        "missing_required": missing_required,
        "recon_plugins": _pick(list(profile.get("recon_plugins", []))),
        "detect_plugins": _pick(list(profile.get("detect_plugins", []))),
        "classic_plugins": _pick(list(profile.get("classic_plugins", []))),
        "env_defaults": dict(profile.get("env_defaults", {})),
    }
