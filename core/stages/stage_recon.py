"""
Estágio de reconhecimento (stage_recon).

Executa os plugins de recon definidos na configuração ou via seleção do
usuário, acumulando hosts, portas, serviços, subdomínios e endpoints
descobertos no WorkflowState.

Plugins típicos deste estágio:
- ReconnaissancePlugin
- PortScannerPlugin
- NmapScannerPlugin
- SubfinderPlugin
- DNSResolverPlugin
- WhatWebScannerPlugin / TechnologyDetectorPlugin
"""

import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

from core.stage_base import ReconStageBase
from core.component_audit import audit, audited_plugin
from core.workflow_state import WorkflowState
from utils.web_discovery import merge_discovery_payload


# Plugins que pertencem ao estágio de reconhecimento
RECON_PLUGIN_NAMES = [
    "ReconnaissancePlugin",
    "PortScannerPlugin",
    "NmapScannerPlugin",
    "FirewallDetectorPlugin",
    "NetworkMapperPlugin",
    "DNSResolverPlugin",
    "SubfinderPlugin",
    "WhatWebScannerPlugin",
    "TechnologyDetectorPlugin",
    "GauCollectorPlugin",
    "KatanaCrawlerPlugin",
    "WebFlowMapperPlugin",
    "PortExposureAudit",
    "SSHPolicyCheck",
    "TrafficAnalyzerPlugin",
]


class StageRecon(ReconStageBase):
    """
    Estágio 1: Reconhecimento.

    Descobre a superfície de ataque do alvo: hosts ativos, portas abertas,
    serviços rodando, tecnologias, subdomínios e endpoints expostos.

    Gate padrão: sempre passa — mesmo sem descobertas, o pipeline continua
    para a detecção (que pode trabalhar apenas com o host principal).
    """

    name = "stage_recon"
    timeout_seconds = 600   # Recon pode demorar — nmap, subfinder, etc.

    def __init__(
        self,
        plugin_manager=None,
        plugin_names: Optional[List[str]] = None,
        storage=None,
    ):
        super().__init__()
        self.plugin_manager = plugin_manager
        self.storage = storage  # Storage opcional para persistência de raw outputs
        # Se não especificado, usa a lista padrão de recon
        self.plugin_names = RECON_PLUGIN_NAMES if plugin_names is None else list(plugin_names)

    def execute(self, state: WorkflowState) -> WorkflowState:
        available = set(self.plugin_manager.plugins) if self.plugin_manager else set()
        for name in self.plugin_names:
            if name not in available:
                with audit(state, name) as record:
                    record.update(status="skipped", reason="unavailable")
        if not self.plugin_manager:
            self.logger.warning("plugin_manager não configurado em StageRecon — pulando")
            return state

        to_run = [n for n in self.plugin_names if n in available]

        if not to_run:
            self.logger.info("Nenhum plugin de recon disponível para execução")
            return state

        self.logger.info(f"Plugins de recon a executar: {to_run}")

        # Se houver apenas 1 plugin ou se abortado, executa sequencialmente
        if len(to_run) <= 1:
            for plugin_name in to_run:
                if state.aborted:
                    break
                self._run_plugin(plugin_name, state)
            return state

        # Execução concorrente para acelerar reconhecimento de rede e web
        max_workers = min(4, len(to_run))
        state_lock = threading.Lock()

        def _worker(pname: str):
            if state.aborted:
                return
            try:
                # Obter snapshot do contexto no momento do disparo
                with state_lock:
                    target = state.target
                    context_dict = state.to_context_dict()

                result = audited_plugin(state, self.plugin_manager, pname, target, context_dict)
                if not result:
                    return

                result_dict = result.to_dict() if hasattr(result, "to_dict") else result

                with state_lock:
                    state.executed_plugins.append(pname)
                    state.plugin_results[pname] = result_dict
                    if self.storage:
                        try:
                            cache_key = f"run_{state.run_id}:{pname}"
                            self.storage.set_cached_result(target, cache_key, result_dict)
                        except Exception as cache_err:
                            self.logger.debug(f"Cache de plugin não persistido: {cache_err}")
                    self._merge_discoveries(result, state)

            except Exception as exc:
                self.logger.error(f"Erro ao executar {pname}: {exc}")
                with state_lock:
                    state.errors.append(f"[{self.name}] {pname}: {exc}")

        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = [executor.submit(_worker, pname) for pname in to_run]
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as exc:
                    self.logger.debug(f"Worker recon error: {exc}")

        return state

    def _run_plugin(self, plugin_name: str, state: WorkflowState):
        """Executa um plugin e integra os resultados ao WorkflowState."""
        try:
            result = audited_plugin(
                state, self.plugin_manager, plugin_name,
                state.target,
                state.to_context_dict(),
            )
            if not result:
                return

            state.executed_plugins.append(plugin_name)
            result_dict = result.to_dict() if hasattr(result, "to_dict") else result
            state.plugin_results[plugin_name] = result_dict

            # Persistir resultado bruto no banco para análise posterior
            if self.storage:
                try:
                    # Chave: run_id:plugin_name para preservar histórico por run
                    cache_key = f"run_{state.run_id}:{plugin_name}"
                    self.storage.set_cached_result(state.target, cache_key, result_dict)
                except Exception as cache_err:
                    self.logger.debug(f"Cache de plugin não persistido: {cache_err}")

            # Incorporar descobertas ao state.discoveries
            self._merge_discoveries(result, state)

        except Exception as exc:
            self.logger.error(f"Erro ao executar {plugin_name}: {exc}")
            state.errors.append(f"[{self.name}] {plugin_name}: {exc}")

    def _merge_discoveries(self, result: Any, state: WorkflowState):
        """
        Faz merge dos dados de um PluginResult no dicionário discoveries.
        Cobre os campos mais comuns retornados por plugins de recon.
        """
        data: Dict = {}
        if hasattr(result, "data") and isinstance(result.data, dict):
            data = result.data
        elif isinstance(result, dict):
            data = result

        merge_discovery_payload(state.discoveries, data)

    def gate_passes(self, state: WorkflowState) -> bool:
        """Recon sempre passa — não bloquear o pipeline por falta de descobertas."""
        return True
