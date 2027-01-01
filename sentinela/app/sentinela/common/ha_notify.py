"""Avisos para o Home Assistant (webhook local): aparelho novo e porta aberta.

O Sentinela chama um webhook do Home Assistant quando aparece um aparelho que
ele nunca viu. Quem decide o que fazer (notificar o celular, etc.) e uma
automacao do HA. Nada sai da rede local: o destino padrao e o proprio HA em
``127.0.0.1:8123``.

Cuidados para nao virar spam:
  - espera alguns minutos antes de avisar, para o nome (DHCP) e o tipo
    chegarem e para o agrupamento de MACs reconhecer um aparelho ja conhecido
    que so trocou de MAC privado;
  - nao avisa de aparelho ja rotulado/classificado, nem de endereco fora da LAN;
  - no maximo ``LIMITE_POR_HORA`` avisos por hora (banco vazio no primeiro uso).

Porta aberta (``inbound.answered``: o aparelho aceitou conexao vinda da internet)
sai na hora, uma vez por aparelho e porta a cada ``REPETE_PORTA_S``, com limite
por hora proprio: uma leva de aparelhos novos nao pode calar este aviso.

Presenca (``Presenca``): manda ao HA a lista de celulares e relogios vistos na
rede ha pouco, quando a lista muda e a cada ``BATIMENTO_S``. O GPS dos celulares
pode congelar; a rede nao. Quem conta como "gente em casa" e decisao do HA.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

from sentinela.common import identify

log = logging.getLogger("sentinela.ha_notify")

ESPERA_S = 180.0
LIMITE_POR_HORA = 6
REPETE_PORTA_S = 7 * 86400.0
PRESENTE_S = 1800.0        # visto ha menos disto = esta em casa (celular dormindo some por minutos)
REDE_VIVA_S = 900.0        # nenhum aparelho visto neste prazo = varredura parada, nao casa vazia
BATIMENTO_S = 1800.0
KINDS_PRESENCA = ("phone", "watch")
_PORTA = re.compile(r"[Pp]orta (\d+)")
_ID_OK = re.compile(r"^[A-Za-z0-9_-]{8,128}$")


def url_do_webhook(valor: Optional[str]) -> Optional[str]:
    """Aceita o id do webhook (vira URL local do HA) ou uma URL http(s) completa."""
    v = (valor or "").strip()
    if not v or v.lower() == "null":
        return None
    if v.lower().startswith(("http://", "https://")):
        return v
    if _ID_OK.match(v):
        return f"http://127.0.0.1:8123/api/webhook/{v}"
    return None


def montar_aviso(devs: list[dict], device_id: str, lan_net: Any = None) -> Optional[dict]:
    """Decide se o registro ``device_id`` merece aviso; devolve o conteudo ou None."""
    aparelhos, mapa = identify.agrupar(devs)
    raiz = mapa.get(device_id)
    ap = next((a for a in aparelhos if a["id"] == raiz), None)
    if ap is None:
        return None
    if len(ap.get("members") or []) > 1:
        return None                      # aparelho ja conhecido, so mudou de MAC
    if ap.get("label") or (ap.get("trust_state") or "unknown") != "unknown":
        return None                      # ja classificado pelo usuario
    e = identify.enrich(ap, lan_net)
    if e["internal"] or not (e.get("ip4") or e.get("ip6")):
        return None
    return {
        "type": "device.new",
        "id": ap["id"],
        "name": e["display_name"],
        "kind": e["kind_label"],
        "ip": e.get("ip4") or e.get("ip6") or "",
        "mac": e.get("mac") or "",
        "vendor": e.get("mac_vendor") or "",
        "os": e.get("os") or "",
        "private_mac": bool(e["private_mac"]),
        "first_seen": e.get("first_seen") or "",
    }


def montar_aviso_porta(devs: list[dict], evento: dict, lan_net: Any = None) -> Optional[dict]:
    """Conteudo do aviso de porta aberta. Vale para qualquer aparelho, confiavel ou nao."""
    m = _PORTA.search(evento.get("title") or "")
    if not m:
        return None
    aparelhos, mapa = identify.agrupar(devs)
    raiz = mapa.get(evento.get("device_id"))
    ap = next((a for a in aparelhos if a["id"] == raiz), None)
    e = identify.enrich(ap, lan_net) if ap else {}
    return {
        "type": "port.open",
        "id": raiz or "",
        "name": e.get("display_name") or "Aparelho desconhecido",
        "kind": e.get("kind_label") or "",
        "ip": e.get("ip4") or e.get("ip6") or "",
        "port": int(m.group(1)),
        "detail": evento.get("detail") or "",
    }


def _post(url: str, corpo: dict) -> None:
    data = json.dumps(corpo, default=str).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=5).read()


class AvisoNovos:
    """Listener do storage: avisa de dispositivo novo e de porta aberta."""

    def __init__(self, storage: Any, url: str, lan_cidr: Optional[str] = None,
                 espera_s: float = ESPERA_S, enviar=_post) -> None:
        self.storage = storage
        self.url = url
        self.espera_s = espera_s
        self.enviar = enviar
        self.enviados = 0
        self.descartados = 0
        self._momentos: list[float] = []
        self._momentos_porta: list[float] = []
        self._portas: dict[tuple, float] = {}
        self._tarefas: set = set()
        try:
            self.lan_net = ipaddress.ip_network(lan_cidr, strict=False) if lan_cidr else None
        except ValueError:
            self.lan_net = None

    def __call__(self, msg: dict) -> None:
        dados = msg.get("payload") or {}
        if msg.get("kind") == "event" and dados.get("type") == "inbound.answered":
            coro = self._tratar_porta(dados)
        elif msg.get("kind") == "device" and dados.get("id"):
            coro = self._tratar(dados["id"])
        else:
            return
        t = asyncio.ensure_future(coro)
        self._tarefas.add(t)
        t.add_done_callback(self._tarefas.discard)

    @staticmethod
    def _cabe(momentos: list[float]) -> bool:
        agora = time.monotonic()
        momentos[:] = [m for m in momentos if agora - m < 3600]
        if len(momentos) >= LIMITE_POR_HORA:
            return False
        momentos.append(agora)
        return True

    def _dentro_do_limite(self) -> bool:
        return self._cabe(self._momentos)

    async def _tratar_porta(self, evento: dict) -> None:
        chave = None
        try:
            aviso = montar_aviso_porta(await self.storage.list_devices(), evento, self.lan_net)
            if aviso is None:
                return
            agora = time.monotonic()
            chave = (aviso["id"], aviso["port"])
            if agora - self._portas.get(chave, float("-inf")) < REPETE_PORTA_S:
                chave = None             # ja avisado: um erro abaixo nao deve liberar a chave
                return
            if not self._cabe(self._momentos_porta):
                chave = None
                self.descartados += 1
                log.warning("aviso de porta aberta descartado (limite por hora): %s porta %s",
                            aviso["name"], aviso["port"])
                return
            self._portas[chave] = agora
            await asyncio.get_running_loop().run_in_executor(None, self.enviar, self.url, aviso)
            self.enviados += 1
            log.info("aviso de porta aberta enviado ao Home Assistant: %s porta %s",
                     aviso["name"], aviso["port"])
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            if chave is not None:
                self._portas.pop(chave, None)   # nao chegou: a proxima ocorrencia tenta de novo
            log.warning("aviso de porta aberta falhou: %s", exc)

    async def _parece(self, devs: list[dict], device_id: str) -> dict:
        """Dono provavel pelo uso (so palpite; o aviso sai de qualquer jeito)."""
        try:
            aparelhos, mapa = identify.agrupar(devs)
            conexoes = await self.storage.conns_por_host(hours=720)
            s = identify.sugerir_donos(aparelhos, conexoes, mapa).get(mapa.get(device_id))
            return {"looks_like": s["name"]} if s else {}
        except Exception as exc:
            log.warning("sugestao de dono falhou: %s", exc)
            return {}

    async def _tratar(self, device_id: str) -> None:
        try:
            await asyncio.sleep(self.espera_s)
            devs = await self.storage.list_devices()
            aviso = montar_aviso(devs, device_id, self.lan_net)
            if aviso is None:
                return
            aviso.update(await self._parece(devs, device_id))
            if aviso.get("looks_like"):
                aviso["name"] += f" — parece {aviso['looks_like']} com MAC novo"
            if not self._dentro_do_limite():
                self.descartados += 1
                log.warning("aviso de aparelho novo descartado (limite por hora): %s", aviso["name"])
                return
            await asyncio.get_running_loop().run_in_executor(None, self.enviar, self.url, aviso)
            self.enviados += 1
            log.info("aviso de aparelho novo enviado ao Home Assistant: %s", aviso["name"])
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # um aviso nunca derruba o coletor
            log.warning("aviso de aparelho novo falhou: %s", exc)


def celulares_presentes(devs: list[dict], lan_net: Any = None,
                        agora: Optional[datetime] = None) -> Optional[list[dict]]:
    """Celulares e relogios vistos ha menos de PRESENTE_S. None = rede sem leitura recente."""
    agora = agora or datetime.now(timezone.utc)
    vistos, rede_viva = [], False
    for ap in identify.agrupar(devs)[0]:
        visto = identify._dt(ap.get("last_seen"))
        if visto is None or identify.is_internal(ap, lan_net):
            continue
        idade = agora - visto
        rede_viva = rede_viva or idade <= timedelta(seconds=REDE_VIVA_S)
        if idade > timedelta(seconds=PRESENTE_S):
            continue
        e = identify.enrich(ap, lan_net)
        if e["kind"] in KINDS_PRESENCA:
            vistos.append({"name": e["display_name"], "kind": e["kind"],
                           "trusted": (ap.get("trust_state") or "unknown") == "trusted"})
    return sorted(vistos, key=lambda v: v["name"]) if rede_viva else None


class Presenca:
    """Laco que informa ao HA quais celulares e relogios estao na rede."""

    def __init__(self, storage: Any, url: str, lan_cidr: Optional[str] = None,
                 enviar=_post) -> None:
        self.storage = storage
        self.url = url
        self.enviar = enviar
        self._ultimo: Optional[list[dict]] = None
        self._quando = float("-inf")
        try:
            self.lan_net = ipaddress.ip_network(lan_cidr, strict=False) if lan_cidr else None
        except ValueError:
            self.lan_net = None

    async def passo(self) -> bool:
        """Uma verificacao; True se mandou a lista ao HA."""
        lista = celulares_presentes(await self.storage.list_devices(), self.lan_net)
        if lista is None:
            return False
        agora = time.monotonic()
        if lista == self._ultimo and agora - self._quando < BATIMENTO_S:
            return False
        await asyncio.get_running_loop().run_in_executor(
            None, self.enviar, self.url, {"type": "presence", "phones": lista})
        self._ultimo, self._quando = lista, agora   # so depois de chegar: falha tenta de novo
        return True

    async def run_forever(self, espera_inicial_s: float = 300.0, intervalo_s: float = 60.0) -> None:
        # Apos ficar parado, o last_seen de todos esta velho: espera algumas varreduras.
        await asyncio.sleep(espera_inicial_s)
        while True:
            try:
                await self.passo()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("aviso de presenca falhou: %s", exc)
            await asyncio.sleep(intervalo_s)
